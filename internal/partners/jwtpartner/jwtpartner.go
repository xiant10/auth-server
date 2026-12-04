// Package jwtpartner is the jwt adapter: a partner that signs a JWT for t10
// with its own private key. There is no discovery: the partner's public keys
// come from a JWKS URL, cached with the oidc adapter's keys, or are given
// inline. The JWT is a bearer token, so a browser brings it only by POST.
package jwtpartner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"auth-server/internal/partners"
	"auth-server/internal/partners/oidc"
)

// Kind is this adapter's name.
const Kind = "jwt"

// Param is the form parameter a browser launch carries the JWT in.
const Param = "proof"

const (
	defaultMaxAge = 5 * time.Minute
	maxMaxAge     = 15 * time.Minute
	skew          = 30 * time.Second
)

// Algorithms are the signatures a partner may allow: asymmetric only, so no
// shared secret can sign one, and never none.
var Algorithms = []string{"ES256", "RS256", "PS256", "EdDSA"}

// Adapter checks JWTs partners sign.
type Adapter struct {
	client *partners.Client
	now    func() time.Time
	keys   *oidc.Keys
}

// New builds the adapter on keys, the key cache it shares with oidc. Nil makes its own.
func New(env partners.Env, keys *oidc.Keys) *Adapter {
	now := env.Now
	if now == nil {
		now = time.Now
	}
	if keys == nil {
		keys = oidc.NewKeys(env.Client, now)
	}
	return &Adapter{client: env.Client, now: now, keys: keys}
}

func (*Adapter) Kind() string { return Kind }

func (*Adapter) Labels() map[string]string {
	return map[string]string{"en": "JWT signed by the partner", "zh": "对方签名的 JWT"}
}

func (*Adapter) BrowserProof() partners.ProofPlace { return partners.ProofPostOnly }

func (*Adapter) Settings() []partners.Setting {
	return []partners.Setting{
		{Name: "issuer", Type: "string", Required: true,
			Labels: map[string]string{"en": "Issuer (the JWT's iss)", "zh": "签发方（JWT 的 iss）"}},
		{Name: "audience", Type: "string", Required: true,
			Labels: map[string]string{"en": "Audience the partner signs for (the JWT's aud)", "zh": "受众（JWT 的 aud）"}},
		{Name: "algorithms", Type: "list", Options: Algorithms, Default: strings.Join(Algorithms, " "),
			Labels: map[string]string{"en": "Allowed algorithms, space separated", "zh": "允许的签名算法（空格分隔）"}},
		{Name: "jwks_url", Type: "url",
			Labels: map[string]string{"en": "Partner's JWKS URL (https), or give the keys below", "zh": "对方 JWKS 地址（https），或在下方直接填写公钥"}},
		{Name: "public_keys", Type: "text",
			Labels: map[string]string{"en": "Partner's public keys: a JWKS, or PEM public keys", "zh": "对方公钥：JWKS 或 PEM 公钥"}},
		{Name: "max_age", Type: "number", Default: "300",
			Labels: map[string]string{"en": "Maximum age of a JWT, by its iat, in seconds (at most 900)", "zh": "JWT 最长有效期（按 iat 计，秒，最长 900）"}},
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
	issuer, audience, jwksURL string
	algorithms                []string
	inline                    []key
	maxAge                    time.Duration
}

// key is an inline public key, with the kid and algorithm a JWK names, if any.
type key struct {
	kid, alg string
	pub      crypto.PublicKey
}

func read(settings map[string]string) (config, error) {
	c := config{
		issuer: strings.TrimSpace(settings["issuer"]), audience: strings.TrimSpace(settings["audience"]),
		jwksURL: strings.TrimSpace(settings["jwks_url"]), maxAge: defaultMaxAge,
	}
	if c.issuer == "" {
		return config{}, partners.Invalid("settings.issuer", "required")
	}
	if c.audience == "" {
		return config{}, partners.Invalid("settings.audience", "required")
	}
	algs := settings["algorithms"]
	if strings.TrimSpace(algs) == "" {
		algs = strings.Join(Algorithms, " ")
	}
	for _, alg := range strings.Fields(strings.ReplaceAll(algs, ",", " ")) {
		if !slices.Contains(Algorithms, alg) {
			return config{}, partners.Invalid("settings.algorithms", "only "+strings.Join(Algorithms, ", "))
		}
		if !slices.Contains(c.algorithms, alg) {
			c.algorithms = append(c.algorithms, alg)
		}
	}
	inline := strings.TrimSpace(settings["public_keys"])
	switch {
	case c.jwksURL == "" && inline == "":
		return config{}, partners.Invalid("settings.jwks_url", "a JWKS URL or public keys are required")
	case c.jwksURL != "" && inline != "":
		return config{}, partners.Invalid("settings.public_keys", "give a JWKS URL or public keys, not both")
	case inline != "":
		keys, err := parseKeys(inline)
		if err != nil {
			return config{}, err
		}
		c.inline = keys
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

// parseKeys reads a JWKS, or one or more PEM public keys. A private key is refused.
func parseKeys(text string) ([]key, error) {
	bad := func(why string) error { return partners.Invalid("settings.public_keys", why) }
	var keys []key
	if strings.HasPrefix(text, "{") {
		var doc struct {
			Keys []oidc.JWK `json:"keys"`
		}
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return nil, bad("not a JWKS")
		}
		for _, j := range doc.Keys {
			if j.Use != "" && j.Use != "sig" {
				continue
			}
			pub, err := j.PublicKey()
			if err != nil {
				return nil, bad("key " + j.Kid + ": " + err.Error())
			}
			keys = append(keys, key{kid: j.Kid, alg: j.Alg, pub: pub})
		}
	} else {
		rest := []byte(text)
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "PUBLIC KEY" {
				return nil, bad("only PEM PUBLIC KEY blocks; never send a private key")
			}
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, bad("not a PEM public key")
			}
			if r, ok := pub.(*rsa.PublicKey); ok && r.N.BitLen() < 2048 {
				return nil, bad("RSA key under 2048 bits")
			}
			keys = append(keys, key{pub: pub})
		}
	}
	if len(keys) == 0 {
		return nil, bad("no signing keys")
	}
	return keys, nil
}

// Validate checks settings when saved, and that a JWKS URL is one the guarded client would call.
func (a *Adapter) Validate(ctx context.Context, settings, _ map[string]string) error {
	c, err := read(settings)
	if err != nil {
		return err
	}
	if c.jwksURL != "" {
		return a.client.CheckURL(ctx, "settings.jwks_url", c.jwksURL)
	}
	return nil
}

// Check reads the partner's keys and names them.
func (a *Adapter) Check(ctx context.Context, p partners.Partner) (map[string]any, error) {
	c, err := read(p.Settings)
	if err != nil {
		return nil, err
	}
	found := map[string]any{"issuer": c.issuer, "audience": c.audience, "algorithms": strings.Join(c.algorithms, " ")}
	if c.jwksURL == "" {
		found["inline_keys"] = len(c.inline)
		return found, nil
	}
	kids, err := a.keys.KeyIDs(ctx, c.jwksURL)
	if err != nil {
		return nil, err
	}
	found["jwks_url"], found["key_ids"] = c.jwksURL, kids
	return found, nil
}

// Verify checks a JWT from a backend, or from a browser's POST form.
func (a *Adapter) Verify(ctx context.Context, p partners.Partner, in partners.Proof) (partners.Verified, error) {
	c, err := read(p.Settings)
	if err != nil {
		return partners.Verified{}, partners.Unavailable("partner misconfigured: " + err.Error())
	}
	raw := strings.TrimSpace(in.Raw)
	if !in.Backend {
		raw = strings.TrimSpace(in.Values.Get(Param))
	}
	if raw == "" {
		return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
	}
	var keyErr error
	claims := jwt.MapClaims{}
	_, err = jwt.NewParser(
		jwt.WithValidMethods(c.algorithms),
		jwt.WithIssuer(c.issuer),
		jwt.WithAudience(c.audience),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(skew),
		jwt.WithTimeFunc(a.now),
	).ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k, err := a.key(ctx, c, kid, t.Method.Alg())
		keyErr = err
		return k, err
	})
	switch {
	case keyErr != nil:
		return partners.Verified{}, keyErr
	case err == nil:
	case errors.Is(err, jwt.ErrTokenExpired), errors.Is(err, jwt.ErrTokenUsedBeforeIssued), errors.Is(err, jwt.ErrTokenNotValidYet):
		return partners.Verified{}, partners.Refuse(partners.ReasonExpired)
	case errors.Is(err, jwt.ErrTokenInvalidIssuer), errors.Is(err, jwt.ErrTokenInvalidAudience):
		return partners.Verified{}, partners.Refuse(partners.ReasonWrongPartner)
	case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrTokenUnverifiable):
		return partners.Verified{}, partners.Refuse(partners.ReasonBadSignature)
	default:
		return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
	}
	// It proves a recent sign-in, so it needs an iat, however long its exp.
	issued, _ := claims.GetIssuedAt()
	now := a.now()
	if issued == nil || now.After(issued.Add(c.maxAge+skew)) {
		return partners.Verified{}, partners.Refuse(partners.ReasonExpired)
	}
	replay := partners.HashKey(oidc.SignedPart(raw))
	if jti, _ := claims["jti"].(string); jti != "" {
		replay = "jti:" + jti
	}
	return partners.Verified{Claims: map[string]any(claims), ReplayKey: replay, ExpiresAt: issued.Add(c.maxAge + skew)}, nil
}

// key finds the public key for a JWT: from the JWKS URL through the shared
// cache, or among the inline keys. With no kid, every inline key that fits the
// algorithm is tried.
func (a *Adapter) key(ctx context.Context, c config, kid, alg string) (any, error) {
	if c.jwksURL != "" {
		return a.keys.Key(ctx, c.jwksURL, kid, alg)
	}
	set := jwt.VerificationKeySet{}
	for _, k := range c.inline {
		if (kid != "" && k.kid != kid) || (k.alg != "" && k.alg != alg) || !fits(k.pub, alg) {
			continue
		}
		set.Keys = append(set.Keys, k.pub)
	}
	if len(set.Keys) == 0 {
		return nil, partners.Refuse(partners.ReasonBadSignature)
	}
	return set, nil
}

// fits says whether pub can check alg's signatures.
func fits(pub crypto.PublicKey, alg string) bool {
	switch pub.(type) {
	case *ecdsa.PublicKey:
		return alg == "ES256"
	case *rsa.PublicKey:
		return alg == "RS256" || alg == "PS256"
	case ed25519.PublicKey:
		return alg == "EdDSA"
	}
	return false
}
