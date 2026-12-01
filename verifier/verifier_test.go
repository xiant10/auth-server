package verifier

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAllowsNeedsTheTokenAndEveryLink(t *testing.T) {
	chain := []Link{{Actions: []string{"a:b", "c:d"}}, {Actions: []string{"a:b"}}}
	agent := &Identity{UserID: "usr_1", Scopes: []string{"a:b", "c:d"}, Agent: &Agent{Chain: chain}}
	if !agent.Allows("a:b") {
		t.Error("refused an action on the token and every link")
	}
	if agent.Allows("c:d") {
		t.Error("allowed an action a link had dropped")
	}
	if agent.Allows("e:f") {
		t.Error("allowed an action nobody holds")
	}
	narrow := &Identity{UserID: "usr_1", Scopes: []string{"c:d"}, Agent: &Agent{Chain: chain}}
	if narrow.Allows("a:b") {
		t.Error("allowed an action missing from the token")
	}
	if (&Identity{ServiceID: "svc_x"}).Allows("a:b") {
		t.Error("a service is not a person")
	}
}

// issuer is a fake auth-server: a JWKS, a service token, and grant chains.
type issuer struct {
	srv    *httptest.Server
	key    *ecdsa.PrivateKey
	chains map[string][]Link
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{key: key, chains: map[string][]Link{}}
	is.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/jwks.json":
			pub, _ := key.PublicKey.Bytes()
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kid": "k1", "kty": "EC", "crv": "P-256",
				"x": base64.RawURLEncoding.EncodeToString(pub[1:33]), "y": base64.RawURLEncoding.EncodeToString(pub[33:]),
			}}})
		case r.URL.Path == "/v1/token":
			json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "expires_in": 300})
		case strings.HasPrefix(r.URL.Path, "/v1/grants/"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/grants/"), "/chain")
			json.NewEncoder(w).Encode(map[string]any{"chain": is.chains[id]})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) sign(t *testing.T, c jwt.MapClaims) string {
	t.Helper()
	c["iss"] = is.srv.URL
	c["exp"] = time.Now().Add(5 * time.Minute).Unix()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, c)
	tok.Header["kid"] = "k1"
	raw, err := tok.SignedString(is.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPlatformNeedsTheClaimAndTheChain(t *testing.T) {
	is := newIssuer(t)
	is.chains["g_plat"] = []Link{{ID: "g_plat", Actions: []string{"ops:read"}, Platform: true}}
	is.chains["g_ten"] = []Link{{ID: "g_ten", Actions: []string{"ops:read"}}}
	v, err := New(Config{Issuer: is.srv.URL, Service: "t10-ops", ClientSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	delegated := func(grant, tid string, plat bool) jwt.MapClaims {
		c := jwt.MapClaims{"sub": "usr_1", "tid": tid, "aud": []string{"t10-ops"}, "act": map[string]string{"sub": "agent-sre"}, "grant": grant, "scope": "ops:read"}
		if plat {
			c["plat"] = true
		}
		return c
	}
	for _, tc := range []struct {
		name   string
		claims jwt.MapClaims
		want   bool
	}{
		{"platform grant", delegated("g_plat", PlatformTenant, true), true},
		{"tenant grant claiming plat", delegated("g_ten", PlatformTenant, true), false},
		{"platform grant without the claim", delegated("g_plat", PlatformTenant, false), false},
		{"platform grant naming a tenant", delegated("g_plat", "acme", true), false},
		{"a person's own token", jwt.MapClaims{"sub": "usr_1", "aud": []string{"t10"}, "sid": "s1", "plat": true}, false},
	} {
		id, err := v.Verify(context.Background(), is.sign(t, tc.claims))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if id.Platform != tc.want {
			t.Errorf("%s: Platform = %v, want %v", tc.name, id.Platform, tc.want)
		}
	}
}
