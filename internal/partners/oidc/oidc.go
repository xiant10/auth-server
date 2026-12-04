// Package oidc is the oidc adapter: a partner that is an OpenID Connect
// provider. In a browser, t10 runs a code flow with PKCE, state and nonce
// against it; the partner, already holding the person's session, answers at
// once. A backend sends an ID token the partner issued to t10's client ID.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"auth-server/internal/partners"
)

// Kind is this adapter's name.
const Kind = "oidc"

const (
	discoveryTTL  = 10 * time.Minute
	defaultMaxAge = 5 * time.Minute
	maxMaxAge     = 15 * time.Minute
	skew          = 30 * time.Second
)

// Algorithms are the ID token signatures taken: asymmetric only, so a
// client secret can never sign one.
var Algorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

// Adapter talks to OIDC partners.
type Adapter struct {
	client *partners.Client
	dev    bool
	now    func() time.Time
	keys   *Keys

	mu        sync.Mutex
	discovery map[string]discovered
}

type discovered struct {
	doc     Discovery
	fetched time.Time
}

// Discovery is the part of a provider's metadata t10 uses.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint,omitempty"`
	JWKSURI               string `json:"jwks_uri"`
}

// New builds the adapter, with its own key cache.
func New(env partners.Env) *Adapter { return NewShared(env, nil) }

// NewShared builds the adapter on a key cache other adapters use too, such as
// jwt's. Nil makes its own.
func NewShared(env partners.Env, keys *Keys) *Adapter {
	now := env.Now
	if now == nil {
		now = time.Now
	}
	if keys == nil {
		keys = NewKeys(env.Client, now)
	}
	return &Adapter{client: env.Client, dev: env.DevMode, now: now, keys: keys, discovery: map[string]discovered{}}
}

func (*Adapter) Kind() string { return Kind }

func (*Adapter) Labels() map[string]string {
	return map[string]string{"en": "OpenID Connect", "zh": "OpenID Connect（OIDC）"}
}

func (*Adapter) BrowserProof() partners.ProofPlace { return partners.ProofStart }

func (*Adapter) Settings() []partners.Setting {
	return []partners.Setting{
		{Name: "issuer", Type: "url", Required: true,
			Labels: map[string]string{"en": "Issuer URL", "zh": "签发方（Issuer）地址"}},
		{Name: "client_id", Type: "string", Required: true,
			Labels: map[string]string{"en": "Client ID t10 was registered with", "zh": "t10 在对方的客户端 ID"}},
		{Name: "client_secret", Type: "string", Required: true, Secret: true,
			Labels: map[string]string{"en": "Client secret", "zh": "客户端密钥"}},
		{Name: "scopes", Type: "list", Default: "openid email profile",
			Labels: map[string]string{"en": "Scopes, space separated", "zh": "授权范围（空格分隔）"}},
		{Name: "token_auth", Type: "enum", Options: []string{"client_secret_basic", "client_secret_post"}, Default: "client_secret_basic",
			Labels: map[string]string{"en": "How t10 sends its secret to the token endpoint", "zh": "令牌端点的客户端认证方式"}},
		{Name: "max_age", Type: "number", Default: "300",
			Labels: map[string]string{"en": "Maximum age of an ID token from a backend, in seconds (at most 900)", "zh": "后端传来的 ID 令牌最长有效期（秒，最长 900）"}},
	}
}

func (*Adapter) DefaultClaims() partners.ClaimMap {
	return partners.ClaimMap{
		Subject: partners.Field{Path: "sub"},
		Email:   partners.Field{Path: "email", Lowercase: true, Trim: true},
		Name:    partners.Field{Path: "name", Trim: true},
		Phone:   partners.Field{Path: "phone_number", Trim: true},
		AMR:     partners.Field{Path: "amr"},
	}
}

type config struct {
	issuer, clientID, tokenAuth string
	scopes                      []string
	maxAge                      time.Duration
}

func read(settings map[string]string) (config, error) {
	c := config{
		issuer: strings.TrimSpace(settings["issuer"]), clientID: strings.TrimSpace(settings["client_id"]),
		tokenAuth: settings["token_auth"], maxAge: defaultMaxAge,
	}
	if u, err := url.Parse(c.issuer); err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return config{}, partners.Invalid("settings.issuer", "a URL with no query")
	}
	if c.clientID == "" {
		return config{}, partners.Invalid("settings.client_id", "required")
	}
	switch c.tokenAuth {
	case "":
		c.tokenAuth = "client_secret_basic"
	case "client_secret_basic", "client_secret_post":
	default:
		return config{}, partners.Invalid("settings.token_auth", "client_secret_basic or client_secret_post")
	}
	scopes := settings["scopes"]
	if strings.TrimSpace(scopes) == "" {
		scopes = "openid email profile"
	}
	c.scopes = strings.Fields(strings.ReplaceAll(scopes, ",", " "))
	if !slices.Contains(c.scopes, "openid") {
		c.scopes = append([]string{"openid"}, c.scopes...)
	}
	if raw := settings["max_age"]; raw != "" {
		secs, err := strconv.Atoi(raw)
		if err != nil || secs <= 0 || time.Duration(secs)*time.Second > maxMaxAge {
			return config{}, partners.Invalid("settings.max_age", "1 to 900 seconds")
		}
		c.maxAge = time.Duration(secs) * time.Second
	}
	return c, nil
}

func (*Adapter) Validate(_ context.Context, settings, _ map[string]string) error {
	_, err := read(settings)
	return err
}

// Check fetches the provider's metadata and keys.
func (a *Adapter) Check(ctx context.Context, p partners.Partner) (map[string]any, error) {
	c, err := read(p.Settings)
	if err != nil {
		return nil, err
	}
	if p.Secret("client_secret") == "" {
		return nil, partners.Invalid("secrets.client_secret", "required")
	}
	d, err := a.discover(ctx, c.issuer)
	if err != nil {
		var refused *partners.Refused
		if errors.As(err, &refused) {
			return nil, partners.Invalid("settings.issuer", "the provider names another issuer")
		}
		return nil, err
	}
	kids, err := a.keys.KeyIDs(ctx, d.JWKSURI)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"issuer": d.Issuer, "authorization_endpoint": d.AuthorizationEndpoint, "token_endpoint": d.TokenEndpoint,
		"userinfo_endpoint": d.UserinfoEndpoint, "scopes": strings.Join(c.scopes, " "), "key_ids": kids,
	}, nil
}

// discover reads the provider's metadata, cached for 10 minutes, keeping the
// last good copy when the provider is down. Its issuer must be the one set.
func (a *Adapter) discover(ctx context.Context, issuer string) (Discovery, error) {
	a.mu.Lock()
	cached, ok := a.discovery[issuer]
	a.mu.Unlock()
	if ok && a.now().Sub(cached.fetched) < discoveryTTL {
		return cached.doc, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return Discovery{}, partners.Unavailable("bad issuer URL")
	}
	req.Header.Set("Accept", "application/json")
	status, body, err := a.client.Do(req)
	if err == nil && status != http.StatusOK {
		err = partners.Unavailable("discovery answered " + http.StatusText(status))
	}
	var doc Discovery
	if err == nil && json.Unmarshal(body, &doc) != nil {
		err = partners.Unavailable("discovery isn't JSON")
	}
	if err != nil {
		if ok {
			return cached.doc, nil
		}
		return Discovery{}, err
	}
	if doc.Issuer != issuer {
		return Discovery{}, partners.Refuse(partners.ReasonWrongPartner)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return Discovery{}, partners.Unavailable("discovery is missing endpoints")
	}
	a.mu.Lock()
	a.discovery[issuer] = discovered{doc: doc, fetched: a.now()}
	a.mu.Unlock()
	return doc, nil
}

// Start sends the browser to the provider with state, a nonce and PKCE.
func (a *Adapter) Start(ctx context.Context, p partners.Partner, req partners.StartRequest, pending *partners.Pending) (string, error) {
	c, err := read(p.Settings)
	if err != nil {
		return "", partners.Unavailable("partner misconfigured: " + err.Error())
	}
	d, err := a.discover(ctx, c.issuer)
	if err != nil {
		return "", err
	}
	target, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil || target.Host == "" || (target.Scheme != "https" && !(a.dev && target.Scheme == "http")) {
		return "", partners.Unavailable("bad authorization endpoint")
	}
	pending.Nonce = random()
	pending.Verifier = random()
	challenge := sha256.Sum256([]byte(pending.Verifier))
	q := target.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.clientID)
	q.Set("redirect_uri", req.Callback)
	q.Set("scope", strings.Join(c.scopes, " "))
	q.Set("state", req.State)
	q.Set("nonce", pending.Nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	if req.Hint != "" {
		q.Set("login_hint", req.Hint)
	}
	target.RawQuery = q.Encode()
	return target.String(), nil
}

// Verify checks a callback's code, or a backend's ID token.
func (a *Adapter) Verify(ctx context.Context, p partners.Partner, in partners.Proof) (partners.Verified, error) {
	c, err := read(p.Settings)
	if err != nil {
		return partners.Verified{}, partners.Unavailable("partner misconfigured: " + err.Error())
	}
	d, err := a.discover(ctx, c.issuer)
	if err != nil {
		return partners.Verified{}, err
	}
	if in.Pending != nil {
		return a.callback(ctx, p, c, d, in)
	}
	if !in.Backend {
		return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
	}
	claims, err := a.idToken(ctx, c, d, strings.TrimSpace(in.Raw))
	if err != nil {
		return partners.Verified{}, err
	}
	// From a backend, only a fresh token: it proves a recent sign-in, not just
	// one that hasn't expired.
	issued, _ := claims.GetIssuedAt()
	now := a.now()
	if issued == nil || issued.After(now.Add(skew)) || now.After(issued.Add(c.maxAge+skew)) {
		return partners.Verified{}, partners.Refuse(partners.ReasonExpired)
	}
	return verified(claims, in.Raw, issued.Add(c.maxAge+skew)), nil
}

// callback redeems the code for an ID token bound to this browser's nonce, and
// reads userinfo when a mapped claim isn't in it.
func (a *Adapter) callback(ctx context.Context, p partners.Partner, c config, d Discovery, in partners.Proof) (partners.Verified, error) {
	code := in.Values.Get("code")
	if code == "" || in.Callback == "" {
		return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
	}
	// RFC 9207: a provider that names itself must be the one this browser went to.
	if iss := in.Values.Get("iss"); iss != "" && iss != d.Issuer {
		return partners.Verified{}, partners.Refuse(partners.ReasonWrongPartner)
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {in.Callback},
		"code_verifier": {in.Pending.Verifier},
	}
	secret := p.Secret("client_secret")
	if c.tokenAuth == "client_secret_post" {
		form.Set("client_id", c.clientID)
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return partners.Verified{}, partners.Unavailable("bad token endpoint")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.tokenAuth == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(c.clientID), url.QueryEscape(secret))
	}
	status, body, err := a.client.Do(req)
	if err != nil {
		return partners.Verified{}, err
	}
	if status != http.StatusOK {
		return partners.Verified{}, partners.Refuse(partners.ReasonRejected)
	}
	var tokens struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &tokens) != nil || tokens.IDToken == "" {
		return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
	}
	claims, err := a.idToken(ctx, c, d, tokens.IDToken)
	if err != nil {
		return partners.Verified{}, err
	}
	if nonce, _ := claims["nonce"].(string); nonce == "" || nonce != in.Pending.Nonce {
		return partners.Verified{}, partners.Refuse(partners.ReasonReplayed)
	}
	if d.UserinfoEndpoint != "" && tokens.AccessToken != "" && missing(p.ClaimMap.Over(a.DefaultClaims()), claims) {
		if err := a.userinfo(ctx, d, tokens.AccessToken, claims); err != nil {
			return partners.Verified{}, err
		}
	}
	exp, _ := claims.GetExpirationTime()
	return verified(claims, tokens.IDToken, exp.Time), nil
}

// missing reports whether a mapped field other than the subject isn't in claims.
func missing(m partners.ClaimMap, claims map[string]any) bool {
	for _, f := range []partners.Field{m.Email, m.Name, m.Phone} {
		if f.Path != "" && partners.Lookup(claims, f.Path) == nil {
			return true
		}
	}
	return false
}

// userinfo adds the provider's profile to claims, never replacing what the
// signed ID token says. Its sub must be the ID token's.
func (a *Adapter) userinfo(ctx context.Context, d Discovery, accessToken string, claims jwt.MapClaims) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.UserinfoEndpoint, nil)
	if err != nil {
		return partners.Unavailable("bad userinfo endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	status, body, err := a.client.Do(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return partners.Refuse(partners.ReasonRejected)
	}
	var profile map[string]any
	if json.Unmarshal(body, &profile) != nil {
		// A signed userinfo (application/jwt) isn't read; the ID token stands alone.
		return nil
	}
	if sub, _ := profile["sub"].(string); sub != claims["sub"] {
		return partners.Refuse(partners.ReasonWrongPartner)
	}
	for k, v := range profile {
		if _, ok := claims[k]; !ok {
			claims[k] = v
		}
	}
	return nil
}

// idToken checks an ID token's signature against the provider's keys, and its
// iss, aud (and azp, when there are several audiences) and exp.
func (a *Adapter) idToken(ctx context.Context, c config, d Discovery, raw string) (jwt.MapClaims, error) {
	var keyErr error
	claims := jwt.MapClaims{}
	_, err := jwt.NewParser(
		jwt.WithValidMethods(Algorithms),
		jwt.WithIssuer(d.Issuer),
		jwt.WithAudience(c.clientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(skew),
		jwt.WithTimeFunc(a.now),
	).ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, err := a.keys.Key(ctx, d.JWKSURI, kid, t.Method.Alg())
		keyErr = err
		return key, err
	})
	switch {
	case keyErr != nil:
		return nil, keyErr
	case err == nil:
	case errors.Is(err, jwt.ErrTokenExpired), errors.Is(err, jwt.ErrTokenUsedBeforeIssued), errors.Is(err, jwt.ErrTokenNotValidYet):
		return nil, partners.Refuse(partners.ReasonExpired)
	case errors.Is(err, jwt.ErrTokenInvalidIssuer), errors.Is(err, jwt.ErrTokenInvalidAudience):
		return nil, partners.Refuse(partners.ReasonWrongPartner)
	case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrTokenUnverifiable):
		return nil, partners.Refuse(partners.ReasonBadSignature)
	default:
		return nil, partners.Refuse(partners.ReasonMalformed)
	}
	if aud, _ := claims.GetAudience(); len(aud) > 1 {
		if azp, _ := claims["azp"].(string); azp != c.clientID {
			return nil, partners.Refuse(partners.ReasonWrongPartner)
		}
	}
	return claims, nil
}

// verified keys a token for the replay guard by its jti, or else by the hash
// of its signed part: the signature's encoding can be varied without breaking
// it, so a hash of the whole token would let one be replayed.
func verified(claims jwt.MapClaims, raw string, expires time.Time) partners.Verified {
	key := partners.HashKey(SignedPart(raw))
	if jti, _ := claims["jti"].(string); jti != "" {
		key = "jti:" + jti
	}
	return partners.Verified{Claims: map[string]any(claims), ReplayKey: key, ExpiresAt: expires}
}

// SignedPart is a compact JWS's header and payload, which its signature fixes byte for byte.
func SignedPart(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.LastIndexByte(raw, '.'); i >= 0 {
		return raw[:i]
	}
	return raw
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
