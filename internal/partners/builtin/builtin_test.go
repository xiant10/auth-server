package builtin

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"auth-server/internal/partners"
	"auth-server/internal/partners/adaptertest"
	"auth-server/internal/partners/jwtpartner"
	"auth-server/internal/partners/oidc"
	"auth-server/internal/partners/oidc/fakeop"
	"auth-server/internal/partners/signedlink"
)

// fakes are each adapter's fake partner. An adapter with none fails
// TestEveryAdapterPassesTheSharedChecks.
var fakes = map[string]func(t *testing.T, env partners.Env, clock *clock) adaptertest.Fake{
	signedlink.Kind: signedLinkFake,
	oidc.Kind:       oidcFake,
	jwtpartner.Kind: jwtFake,
}

// clock is a test's time, which a fake may move on.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.at }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); c.at = c.at.Add(d); c.mu.Unlock() }

func TestEveryAdapterPassesTheSharedChecks(t *testing.T) {
	for _, kind := range Registry(partners.Env{Client: partners.NewClient(true)}).Kinds() {
		t.Run(kind, func(t *testing.T) {
			fake, ok := fakes[kind]
			if !ok {
				t.Fatalf("adapter %s has no fake partner for the shared checks", kind)
			}
			// Each adapter gets its own client and clock, so the checks see its calls alone.
			c := &clock{at: time.Now()}
			env := partners.Env{Client: partners.NewClient(true), DevMode: true, Now: c.Now}
			adapter, _ := Registry(env).Lookup(kind)
			adaptertest.Run(t, adapter, fake(t, env, c))
		})
	}
}

// oidcFake is the fake provider, handing backend ID tokens. Down rotates its
// key and stops it, so the adapter must fetch keys it can't reach.
func oidcFake(t *testing.T, env partners.Env, c *clock) adaptertest.Fake {
	op := fakeop.New("t10-client", "fake-secret")
	op.SetClock(c.Now)
	srv := httptest.NewServer(op)
	t.Cleanup(srv.Close)
	op.SetIssuer(srv.URL)
	other := fakeop.New("another-client", "x")
	other.SetClock(c.Now)
	other.SetIssuer(srv.URL)
	proof := func(raw string) partners.Proof { return partners.Proof{Raw: raw, Backend: true} }
	return adaptertest.Fake{
		Partner: partners.Partner{ID: "prt_fake_oidc", Adapter: oidc.Kind, Settings: map[string]string{
			"issuer": srv.URL, "client_id": "t10-client",
		}}.WithSecrets(map[string]string{"client_secret": "fake-secret"}),
		Valid: func(s string) partners.Proof { return proof(op.IDToken(map[string]any{"sub": s})) },
		Expired: func(s string) partners.Proof {
			at := c.Now().Add(-10 * time.Minute)
			return proof(op.IDToken(map[string]any{"sub": s, "iat": at.Unix()}))
		},
		NoSubject: func() partners.Proof { return proof(op.IDToken(nil)) },
		// The same provider, but the token is for another client.
		ForOther: func(s string) partners.Proof { return proof(other.IDToken(map[string]any{"sub": s})) },
		Down: func() {
			op.Rotate()
			c.Advance(2 * time.Minute)
			srv.Close()
		},
		Client: env.Client,
	}
}

// jwtFake signs with the fake provider's key, served as a bare JWKS. The
// partner's audience is t10's; another partner's is someone else's.
func jwtFake(t *testing.T, env partners.Env, c *clock) adaptertest.Fake {
	op := fakeop.New("t10-at-partner", "unused")
	op.SetClock(c.Now)
	srv := httptest.NewServer(op)
	t.Cleanup(srv.Close)
	op.SetIssuer("https://partner.example")
	proof := func(raw string) partners.Proof { return partners.Proof{Raw: raw, Backend: true} }
	return adaptertest.Fake{
		Partner: partners.Partner{ID: "prt_fake_jwt", Adapter: jwtpartner.Kind, Settings: map[string]string{
			"issuer": "https://partner.example", "audience": "t10-at-partner", "jwks_url": srv.URL + "/jwks",
		}},
		Valid: func(s string) partners.Proof { return proof(op.IDToken(map[string]any{"sub": s})) },
		Expired: func(s string) partners.Proof {
			return proof(op.IDToken(map[string]any{"sub": s, "iat": c.Now().Add(-10 * time.Minute).Unix(), "exp": nil}))
		},
		NoSubject: func() partners.Proof { return proof(op.IDToken(nil)) },
		ForOther: func(s string) partners.Proof {
			return proof(op.IDToken(map[string]any{"sub": s, "aud": "another-partner's-audience"}))
		},
		Down: func() {
			op.Rotate()
			c.Advance(2 * time.Minute)
			srv.Close()
		},
		Client: env.Client,
	}
}

var nonces atomic.Int64

func signedLinkFake(t *testing.T, _ partners.Env, c *clock) adaptertest.Fake {
	settings := map[string]string{"algorithm": signedlink.HMACSHA256}
	const secret = "a-shared-secret-of-some-length"
	link := func(subject string, at time.Time, key string) partners.Proof {
		v := url.Values{"ts": {strconv.FormatInt(at.Unix(), 10)}, "nonce": {fmt.Sprint("n", nonces.Add(1))}}
		if subject != "" {
			v.Set("uid", subject)
		}
		sig, err := signedlink.Sign(v, settings, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		v.Set("sign", sig)
		return partners.Proof{Values: v}
	}
	return adaptertest.Fake{
		Partner:   partners.Partner{ID: "prt_fake", Adapter: signedlink.Kind, Settings: settings}.WithSecrets(map[string]string{"secret": secret}),
		Valid:     func(s string) partners.Proof { return link(s, c.Now(), secret) },
		Expired:   func(s string) partners.Proof { return link(s, c.Now().Add(-10*time.Minute), secret) },
		NoSubject: func() partners.Proof { return link("", c.Now(), secret) },
		ForOther:  func(s string) partners.Proof { return link(s, c.Now(), "another-partner's-secret") },
	}
}

// recorder watches the shared checks without failing this test.
type recorder struct{ failures []string }

func (r *recorder) Helper()             {}
func (r *recorder) Logf(string, ...any) {}
func (r *recorder) Errorf(f string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(f, args...))
}

// broken accepts anything, as a careless adapter might.
type broken struct{ partners.Adapter }

func (broken) Verify(context.Context, partners.Partner, partners.Proof) (partners.Verified, error) {
	return partners.Verified{Claims: map[string]any{"subject": "k-1001"}, ExpiresAt: time.Now()}, nil
}

func TestTheSharedChecksCatchABrokenAdapter(t *testing.T) {
	env := partners.Env{Client: partners.NewClient(true)}
	r := &recorder{}
	adaptertest.Run(r, broken{signedlink.New(env)}, signedLinkFake(t, env, &clock{at: time.Now()}))
	if len(r.failures) < 3 {
		t.Fatalf("a broken adapter passed the shared checks: %v", r.failures)
	}
}
