// Package fakeop is a fake OpenID Connect provider, for tests and dev mode
// only: it serves discovery, JWKS, authorize (answering at once, as a partner
// whose user is already signed in would), token and userinfo. Its keys are
// made when it starts. Switches make it misbehave the ways real ones do.
package fakeop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Provider is the fake. Set Issuer to the URL it's served at, before use.
type Provider struct {
	ClientID, ClientSecret string

	mu     sync.Mutex
	issuer string
	key    *ecdsa.PrivateKey
	kid    string
	codes  map[string]grant
	access map[string]map[string]any
	// User is who authorize answers for, when there's no login_hint.
	user map[string]any
	// Switches.
	wrongIssuer, wrongNonce, deny bool
	delay                         time.Duration
	userinfoOnly                  []string
	now                           func() time.Time
}

type grant struct {
	nonce, challenge, redirect string
	claims                     map[string]any
}

// New makes a provider for one client, with a fresh key.
func New(clientID, clientSecret string) *Provider {
	p := &Provider{
		ClientID: clientID, ClientSecret: clientSecret,
		codes: map[string]grant{}, access: map[string]map[string]any{},
		user: map[string]any{"sub": "fake-user-1", "email": "fake-user-1@fake.test", "name": "Fake User"},
		now:  time.Now,
	}
	p.Rotate()
	return p
}

// SetIssuer is the URL the provider is served at, with no trailing slash.
func (p *Provider) SetIssuer(issuer string) { p.mu.Lock(); p.issuer = issuer; p.mu.Unlock() }

// Issuer is the URL the provider names itself by.
func (p *Provider) Issuer() string { p.mu.Lock(); defer p.mu.Unlock(); return p.issuer }

// SetUser is who authorize answers for.
func (p *Provider) SetUser(claims map[string]any) {
	p.mu.Lock()
	p.user = maps.Clone(claims)
	p.mu.Unlock()
}

// SetClock sets the provider's clock, for tests.
func (p *Provider) SetClock(now func() time.Time) { p.mu.Lock(); p.now = now; p.mu.Unlock() }

// WrongIssuer makes ID tokens name another issuer.
func (p *Provider) WrongIssuer(on bool) { p.mu.Lock(); p.wrongIssuer = on; p.mu.Unlock() }

// WrongNonce makes ID tokens carry a nonce the browser wasn't given.
func (p *Provider) WrongNonce(on bool) { p.mu.Lock(); p.wrongNonce = on; p.mu.Unlock() }

// Deny makes authorize answer error=access_denied.
func (p *Provider) Deny(on bool) { p.mu.Lock(); p.deny = on; p.mu.Unlock() }

// Slow delays every answer.
func (p *Provider) Slow(d time.Duration) { p.mu.Lock(); p.delay = d; p.mu.Unlock() }

// UserinfoOnly leaves these claims out of ID tokens, so only userinfo has them.
func (p *Provider) UserinfoOnly(claims ...string) {
	p.mu.Lock()
	p.userinfoOnly = claims
	p.mu.Unlock()
}

// Rotate replaces the signing key with a new one under a new kid.
func (p *Provider) Rotate() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	p.mu.Lock()
	p.key, p.kid = key, random()[:12]
	p.mu.Unlock()
}

// IDToken signs claims as an ID token for the client, filling iss, aud, iat,
// exp and jti unless set. A claim set to nil is left out.
func (p *Provider) IDToken(claims map[string]any) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sign(claims)
}

func (p *Provider) sign(claims map[string]any) string {
	now := p.now()
	all := jwt.MapClaims{
		"iss": p.issuer, "aud": p.ClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": random(),
	}
	if p.wrongIssuer {
		all["iss"] = p.issuer + "/elsewhere"
	}
	for k, v := range claims {
		if v == nil {
			delete(all, k)
		} else {
			all[k] = v
		}
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, all)
	t.Header["kid"] = p.kid
	signed, err := t.SignedString(p.key)
	if err != nil {
		panic(err)
	}
	return signed
}

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	delay := p.delay
	p.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	path := r.URL.Path
	if i := strings.LastIndex(path, "/.well-known/"); i >= 0 {
		path = path[i:]
	} else if i := strings.LastIndex(path, "/"); i >= 0 {
		path = path[i:]
	}
	switch path {
	case "/.well-known/openid-configuration":
		p.discovery(w)
	case "/jwks":
		p.jwks(w)
	case "/authorize":
		p.authorize(w, r)
	case "/token":
		p.token(w, r)
	case "/userinfo":
		p.userinfo(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (p *Provider) discovery(w http.ResponseWriter) {
	iss := p.Issuer()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
		"userinfo_endpoint": iss + "/userinfo", "jwks_uri": iss + "/jwks",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"}, "code_challenge_methods_supported": []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
	})
}

func (p *Provider) jwks(w http.ResponseWriter) {
	p.mu.Lock()
	pub := p.key.PublicKey
	kid := p.kid
	p.mu.Unlock()
	raw, err := pub.Bytes()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	b := base64.RawURLEncoding.EncodeToString
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256", "x": b(raw[1:33]), "y": b(raw[33:]),
	}}})
}

// authorize answers at once for the configured user, or the login_hint.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Host == "" || q.Get("client_id") != p.ClientID {
		http.Error(w, "unknown client or redirect", http.StatusBadRequest)
		return
	}
	back := redirect.Query()
	back.Set("state", q.Get("state"))
	p.mu.Lock()
	defer p.mu.Unlock()
	back.Set("iss", p.issuer)
	switch {
	case p.deny:
		back.Set("error", "access_denied")
	case q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "":
		back.Set("error", "invalid_request")
	default:
		user := maps.Clone(p.user)
		if hint := q.Get("login_hint"); hint != "" {
			user = map[string]any{"sub": hint, "email": hint + "@fake.test", "name": hint}
		}
		code := random()
		p.codes[code] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), claims: user}
		back.Set("code", code)
	}
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code := r.PostForm.Get("code")
	g, ok := p.codes[code]
	delete(p.codes, code)
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != g.redirect ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	claims := maps.Clone(g.claims)
	for _, k := range p.userinfoOnly {
		claims[k] = nil
	}
	claims["nonce"] = g.nonce
	if p.wrongNonce {
		claims["nonce"] = "not-the-nonce"
	}
	access := random()
	p.access[access] = g.claims
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": p.sign(claims),
	})
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	claims, known := p.access[token]
	p.mu.Unlock()
	if !ok || !known {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	writeJSON(w, http.StatusOK, claims)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
