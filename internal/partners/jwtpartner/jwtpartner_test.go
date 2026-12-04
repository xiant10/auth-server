package jwtpartner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"auth-server/internal/partners"
	"auth-server/internal/partners/oidc/fakeop"
)

const (
	issuer   = "https://partner.example"
	audience = "t10"
)

var now = time.Unix(1_800_000_000, 0)

func adapter() *Adapter {
	return New(partners.Env{Client: partners.NewClient(true), DevMode: true, Now: func() time.Time { return now }}, nil)
}

func pemOf(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func partner(settings map[string]string) partners.Partner {
	s := map[string]string{"issuer": issuer, "audience": audience}
	for k, v := range settings {
		s[k] = v
	}
	return partners.Partner{ID: "prt_jwt", Adapter: Kind, Settings: s}
}

// sign makes a JWT with iss, aud, iat and sub filled unless set; a nil claim is left out.
func sign(t *testing.T, method jwt.SigningMethod, key any, kid string, claims map[string]any) string {
	t.Helper()
	all := jwt.MapClaims{"iss": issuer, "aud": audience, "iat": now.Unix(), "sub": "k-1001"}
	for k, v := range claims {
		if v == nil {
			delete(all, k)
		} else {
			all[k] = v
		}
	}
	tok := jwt.NewWithClaims(method, all)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func backend(raw string) partners.Proof { return partners.Proof{Raw: raw, Backend: true} }

func reason(err error) string { return partners.ReasonOf(err) }

func TestEachAllowedAlgorithmWithInlineKeys(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	// Several PEM keys, no kids: each JWT is tried against the keys its algorithm fits.
	p := partner(map[string]string{"public_keys": pemOf(t, &ec.PublicKey) + pemOf(t, &rs.PublicKey) + pemOf(t, edPub)})
	for _, c := range []struct {
		method jwt.SigningMethod
		key    any
	}{{jwt.SigningMethodES256, ec}, {jwt.SigningMethodRS256, rs}, {jwt.SigningMethodPS256, rs}, {jwt.SigningMethodEdDSA, edPriv}} {
		v, err := adapter().Verify(context.Background(), p, backend(sign(t, c.method, c.key, "", nil)))
		if err != nil || v.Claims["sub"] != "k-1001" {
			t.Errorf("%s: got %v, %v", c.method.Alg(), v.Claims, err)
		}
	}
}

func TestUnsignedOrSymmetricIsRefused(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := partner(map[string]string{"public_keys": pemOf(t, &ec.PublicKey)})
	none := sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "", nil)
	// HS256 keyed with the public key's PEM: the classic confusion attack.
	hs := sign(t, jwt.SigningMethodHS256, []byte(pemOf(t, &ec.PublicKey)), "", nil)
	for name, raw := range map[string]string{"none": none, "HS256": hs} {
		if _, err := adapter().Verify(context.Background(), p, backend(raw)); !errors.Is(err, partners.ErrRefused) {
			t.Errorf("%s: got %v, want refused", name, err)
		}
	}
}

func TestOnlyThePartnersAlgorithms(t *testing.T) {
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := partner(map[string]string{"public_keys": pemOf(t, &rs.PublicKey), "algorithms": "PS256"})
	if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodRS256, rs, "", nil))); reason(err) != partners.ReasonBadSignature {
		t.Fatalf("RS256 for a PS256 partner: got %v", err)
	}
	if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodPS256, rs, "", nil))); err != nil {
		t.Fatalf("PS256: %v", err)
	}
}

func TestAJWTForAnotherPartner(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := partner(map[string]string{"public_keys": pemOf(t, &ec.PublicKey)})
	for name, claims := range map[string]map[string]any{
		"another audience": {"aud": "partner-b"},
		"another issuer":   {"iss": "https://elsewhere.example"},
	} {
		if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, ec, "", claims))); reason(err) != partners.ReasonWrongPartner {
			t.Errorf("%s: got %v, want %s", name, err, partners.ReasonWrongPartner)
		}
	}
	// Another key entirely: a bad signature.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, other, "", nil))); reason(err) != partners.ReasonBadSignature {
		t.Errorf("another key: got %v", err)
	}
}

func TestFreshness(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := partner(map[string]string{"public_keys": pemOf(t, &ec.PublicKey), "max_age": "60"})
	for name, claims := range map[string]map[string]any{
		"no iat":                {"iat": nil},
		"older than max_age":    {"iat": now.Add(-2 * time.Minute).Unix()},
		"from the future":       {"iat": now.Add(2 * time.Minute).Unix()},
		"expired, though new":   {"exp": now.Add(-time.Minute).Unix()},
		"long exp, but old iat": {"iat": now.Add(-2 * time.Minute).Unix(), "exp": now.Add(time.Hour).Unix()},
	} {
		if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, ec, "", claims))); reason(err) != partners.ReasonExpired {
			t.Errorf("%s: got %v, want %s", name, err, partners.ReasonExpired)
		}
	}
	v, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, ec, "", map[string]any{"iat": now.Add(-50 * time.Second).Unix()})))
	if err != nil || !v.ExpiresAt.Equal(now.Add(-50*time.Second+60*time.Second+skew)) {
		t.Fatalf("within max_age: %v, expires %v", err, v.ExpiresAt)
	}
}

func TestSingleUseByJTIOrSignedPart(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := partner(map[string]string{"public_keys": pemOf(t, &ec.PublicKey)})
	v, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, ec, "", map[string]any{"jti": "j-1"})))
	if err != nil || v.ReplayKey != "jti:j-1" {
		t.Fatalf("by jti: %q, %v", v.ReplayKey, err)
	}
	raw := sign(t, jwt.SigningMethodES256, ec, "", nil)
	first, err := adapter().Verify(context.Background(), p, backend(raw))
	if err != nil {
		t.Fatal(err)
	}
	// The same JWT with its signature padded still verifies with some libraries;
	// either way it must name the same key, from the signed part alone.
	i := strings.LastIndexByte(raw, '.')
	sig, _ := base64.RawURLEncoding.DecodeString(raw[i+1:])
	again, err := adapter().Verify(context.Background(), p, backend(raw[:i+1]+base64.RawURLEncoding.EncodeToString(sig)))
	if err != nil || again.ReplayKey != first.ReplayKey || !strings.HasPrefix(first.ReplayKey, "sha256:") {
		t.Fatalf("by hash: %q then %q, %v", first.ReplayKey, again.ReplayKey, err)
	}
}

func TestABrowserPostsTheJWTAsProof(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := partner(map[string]string{"public_keys": pemOf(t, &ec.PublicKey)})
	a := adapter()
	if a.BrowserProof() != partners.ProofPostOnly {
		t.Fatal("a bearer JWT must come by POST only")
	}
	form := url.Values{Param: {sign(t, jwt.SigningMethodES256, ec, "", nil)}}
	if _, err := a.Verify(context.Background(), p, partners.Proof{Values: form}); err != nil {
		t.Fatalf("posted proof: %v", err)
	}
	if _, err := a.Verify(context.Background(), p, partners.Proof{Values: url.Values{}}); reason(err) != partners.ReasonMalformed {
		t.Fatalf("no proof: got %v", err)
	}
}

func TestInlineJWKSPicksTheKeyByKid(t *testing.T) {
	a1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := func(kid string, k *ecdsa.PublicKey) map[string]string {
		raw, _ := k.Bytes()
		b := base64.RawURLEncoding.EncodeToString
		return map[string]string{"kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256", "x": b(raw[1:33]), "y": b(raw[33:])}
	}
	doc, _ := json.Marshal(map[string]any{"keys": []any{jwk("one", &a1.PublicKey), jwk("two", &a2.PublicKey)}})
	p := partner(map[string]string{"public_keys": string(doc)})
	if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, a2, "two", nil))); err != nil {
		t.Fatalf("kid two: %v", err)
	}
	if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, a2, "one", nil))); reason(err) != partners.ReasonBadSignature {
		t.Fatalf("key two under kid one: got %v", err)
	}
	if _, err := adapter().Verify(context.Background(), p, backend(sign(t, jwt.SigningMethodES256, a2, "three", nil))); reason(err) != partners.ReasonBadSignature {
		t.Fatalf("unknown kid: got %v", err)
	}
	found, err := adapter().Check(context.Background(), p)
	if err != nil || found["inline_keys"] != 2 {
		t.Fatalf("check: %v, %v", found, err)
	}
}

func TestAJWKSURLThroughTheSharedCache(t *testing.T) {
	op := fakeop.New(audience, "unused")
	op.SetIssuer(issuer)
	op.SetClock(func() time.Time { return now })
	srv := httptest.NewServer(op)
	defer srv.Close()
	p := partner(map[string]string{"jwks_url": srv.URL + "/jwks"})
	a := adapter()
	v, err := a.Verify(context.Background(), p, backend(op.IDToken(map[string]any{"sub": "k-2002"})))
	if err != nil || v.Claims["sub"] != "k-2002" {
		t.Fatalf("got %v, %v", v.Claims, err)
	}
	found, err := a.Check(context.Background(), p)
	if err != nil || len(found["key_ids"].([]string)) != 1 {
		t.Fatalf("check: %v, %v", found, err)
	}
	srv.Close()
	if _, err := a.Check(context.Background(), p); !errors.Is(err, partners.ErrUnavailable) {
		t.Fatalf("check with the partner down: got %v", err)
	}
}

func TestSettings(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	der, _ := x509.MarshalECPrivateKey(ec)
	private := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	key := pemOf(t, &ec.PublicKey)
	ctx := context.Background()
	for name, c := range map[string]struct {
		settings map[string]string
		setting  string
	}{
		"no issuer":      {map[string]string{"audience": "t10", "public_keys": key}, "settings.issuer"},
		"no audience":    {map[string]string{"issuer": issuer, "public_keys": key}, "settings.audience"},
		"no keys":        {map[string]string{"issuer": issuer, "audience": "t10"}, "settings.jwks_url"},
		"both":           {map[string]string{"issuer": issuer, "audience": "t10", "public_keys": key, "jwks_url": "https://partner.example/jwks"}, "settings.public_keys"},
		"HS256":          {map[string]string{"issuer": issuer, "audience": "t10", "public_keys": key, "algorithms": "ES256 HS256"}, "settings.algorithms"},
		"none":           {map[string]string{"issuer": issuer, "audience": "t10", "public_keys": key, "algorithms": "none"}, "settings.algorithms"},
		"a private key":  {map[string]string{"issuer": issuer, "audience": "t10", "public_keys": private}, "settings.public_keys"},
		"a short RSA":    {map[string]string{"issuer": issuer, "audience": "t10", "public_keys": pemOf(t, &small.PublicKey)}, "settings.public_keys"},
		"max_age 1000":   {map[string]string{"issuer": issuer, "audience": "t10", "public_keys": key, "max_age": "1000"}, "settings.max_age"},
		"an http JWKS":   {map[string]string{"issuer": issuer, "audience": "t10", "jwks_url": "http://partner.example/jwks"}, "settings.jwks_url"},
		"a private JWKS": {map[string]string{"issuer": issuer, "audience": "t10", "jwks_url": "https://127.0.0.1/jwks"}, "settings.jwks_url"},
	} {
		// Outside dev mode, so the JWKS URL rules apply.
		a := New(partners.Env{Client: partners.NewClient(false)}, nil)
		var se *partners.SettingError
		if err := a.Validate(ctx, c.settings, nil); !errors.As(err, &se) || se.Setting != c.setting {
			t.Errorf("%s: got %v, want a refusal of %s", name, err, c.setting)
		}
	}
	if err := adapter().Validate(ctx, map[string]string{"issuer": issuer, "audience": "t10", "public_keys": key, "algorithms": "ES256"}, nil); err != nil {
		t.Fatalf("good settings refused: %v", err)
	}
}
