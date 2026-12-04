package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"auth-server/internal/partners"
	"auth-server/internal/partners/oidc/fakeop"
)

const callback = "https://auth.example/v1/partners/prt_1/callback"

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.at }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); c.at = c.at.Add(d); c.mu.Unlock() }

type fixture struct {
	op      *fakeop.Provider
	srv     *httptest.Server
	adapter *Adapter
	partner partners.Partner
	clock   *clock
	client  *partners.Client
}

func setup(t *testing.T, settings map[string]string) *fixture {
	t.Helper()
	c := &clock{at: time.Now()}
	op := fakeop.New("t10-client", "fake-secret")
	op.SetClock(c.Now)
	srv := httptest.NewServer(op)
	t.Cleanup(srv.Close)
	op.SetIssuer(srv.URL)
	all := map[string]string{"issuer": srv.URL, "client_id": "t10-client"}
	for k, v := range settings {
		all[k] = v
	}
	client := partners.NewClient(true)
	return &fixture{
		op: op, srv: srv, clock: c, client: client,
		adapter: New(partners.Env{Client: client, DevMode: true, Now: c.Now}),
		partner: partners.Partner{ID: "prt_1", Adapter: Kind, Settings: all}.WithSecrets(map[string]string{"client_secret": "fake-secret"}),
	}
}

// signIn runs the browser's round trip: Start, the provider's authorize, and
// Verify on the callback it answers.
func (f *fixture) signIn(t *testing.T, hint string) (partners.Verified, error) {
	t.Helper()
	ctx := context.Background()
	var pending partners.Pending
	target, err := f.adapter.Start(ctx, f.partner, partners.StartRequest{Callback: callback, State: "st-1", Hint: hint}, &pending)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	u, _ := url.Parse(target)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") != pending.Nonce || q.Get("state") != "st-1" || q.Get("redirect_uri") != callback {
		t.Fatalf("authorize request: %s", target)
	}
	if !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("scope: %q", q.Get("scope"))
	}
	res, err := noRedirects.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	back, _ := url.Parse(res.Header.Get("Location"))
	if back.Query().Get("state") != "st-1" {
		t.Fatalf("callback: %s", back)
	}
	if back.Query().Get("error") != "" {
		return partners.Verified{}, partners.Refuse(partners.ReasonRejected)
	}
	return f.adapter.Verify(ctx, f.partner, partners.Proof{Values: back.Query(), Pending: &pending, Callback: callback})
}

var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func reason(err error) string { return partners.ReasonOf(err) }

func identity(t *testing.T, a *Adapter, p partners.Partner, v partners.Verified) partners.Identity {
	t.Helper()
	id, err := p.ClaimMap.Over(a.DefaultClaims()).Identity(v.Claims)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestTheBrowserRoundTrip(t *testing.T) {
	for _, auth := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(auth, func(t *testing.T) {
			f := setup(t, map[string]string{"token_auth": auth})
			v, err := f.signIn(t, "k-1001")
			if err != nil {
				t.Fatal(err)
			}
			id := identity(t, f.adapter, f.partner, v)
			if id.Subject != "k-1001" || id.Email != "k-1001@fake.test" {
				t.Fatalf("identity: %+v", id)
			}
			if v.ReplayKey == "" || v.ExpiresAt.IsZero() {
				t.Fatalf("verified: %+v", v)
			}
		})
	}
}

func TestACallbackRefusals(t *testing.T) {
	t.Run("the provider declines", func(t *testing.T) {
		f := setup(t, nil)
		f.op.Deny(true)
		if _, err := f.signIn(t, ""); reason(err) != partners.ReasonRejected {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a wrong nonce", func(t *testing.T) {
		f := setup(t, nil)
		f.op.WrongNonce(true)
		if _, err := f.signIn(t, ""); reason(err) != partners.ReasonReplayed {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a token naming another issuer", func(t *testing.T) {
		f := setup(t, nil)
		f.op.WrongIssuer(true)
		if _, err := f.signIn(t, ""); reason(err) != partners.ReasonWrongPartner {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the wrong client secret", func(t *testing.T) {
		f := setup(t, nil)
		f.partner = f.partner.WithSecrets(map[string]string{"client_secret": "not-it"})
		if _, err := f.signIn(t, ""); reason(err) != partners.ReasonRejected {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a callback naming another issuer", func(t *testing.T) {
		f := setup(t, nil)
		pending := partners.Pending{Nonce: "n", Verifier: "v"}
		in := partners.Proof{Values: url.Values{"code": {"c"}, "iss": {"https://elsewhere.example"}}, Pending: &pending, Callback: callback}
		if _, err := f.adapter.Verify(context.Background(), f.partner, in); reason(err) != partners.ReasonWrongPartner {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a code used twice", func(t *testing.T) {
		f := setup(t, nil)
		var pending partners.Pending
		target, _ := f.adapter.Start(context.Background(), f.partner, partners.StartRequest{Callback: callback, State: "s"}, &pending)
		res, err := noRedirects.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		back, _ := url.Parse(res.Header.Get("Location"))
		in := partners.Proof{Values: back.Query(), Pending: &pending, Callback: callback}
		if _, err := f.adapter.Verify(context.Background(), f.partner, in); err != nil {
			t.Fatal(err)
		}
		if _, err := f.adapter.Verify(context.Background(), f.partner, in); reason(err) != partners.ReasonRejected {
			t.Fatalf("second use: got %v", err)
		}
	})
}

func TestUserinfoFillsAMissingClaim(t *testing.T) {
	f := setup(t, nil)
	f.op.UserinfoOnly("email")
	v, err := f.signIn(t, "k-1001")
	if err != nil {
		t.Fatal(err)
	}
	if id := identity(t, f.adapter, f.partner, v); id.Email != "k-1001@fake.test" {
		t.Fatalf("email from userinfo: %+v", id)
	}
}

func TestABackendIDToken(t *testing.T) {
	ctx := context.Background()
	f := setup(t, nil)
	raw := f.op.IDToken(map[string]any{"sub": "k-1001", "jti": "j-1"})
	v, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: raw, Backend: true})
	if err != nil {
		t.Fatal(err)
	}
	if v.ReplayKey != "jti:j-1" {
		t.Fatalf("replay key: %q", v.ReplayKey)
	}
	// With no jti, the token's hash keys it.
	raw = f.op.IDToken(map[string]any{"sub": "k-1001", "jti": nil})
	v1, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: raw, Backend: true})
	if err != nil || v1.ReplayKey == "" {
		t.Fatalf("no jti: %q, %v", v1.ReplayKey, err)
	}
	// The same token sent with its signature's encoding varied still verifies,
	// so it must name the same key.
	for _, variant := range []string{" " + raw + "\n", strings.TrimSuffix(raw, raw[len(raw)-2:]) + "\n" + raw[len(raw)-2:]} {
		if v2, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: variant, Backend: true}); err == nil && v2.ReplayKey != v1.ReplayKey {
			t.Fatalf("a varied token names another key: %q", variant)
		}
	}
	// Another audience.
	if _, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: f.op.IDToken(map[string]any{"sub": "k", "aud": "other"}), Backend: true}); reason(err) != partners.ReasonWrongPartner {
		t.Fatalf("other audience: got %v", err)
	}
	// Older than the maximum age, though not expired.
	f.clock.Advance(-6 * time.Minute)
	old := f.op.IDToken(map[string]any{"sub": "k-1001", "exp": f.clock.Now().Add(time.Hour).Unix()})
	f.clock.Advance(6 * time.Minute)
	if _, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: old, Backend: true}); reason(err) != partners.ReasonExpired {
		t.Fatalf("old token: got %v", err)
	}
	// Several audiences need azp naming t10.
	multi := f.op.IDToken(map[string]any{"sub": "k-1001", "aud": []string{"t10-client", "other"}, "azp": "other"})
	if _, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: multi, Backend: true}); reason(err) != partners.ReasonWrongPartner {
		t.Fatalf("azp: got %v", err)
	}
	// A token signed with a symmetric algorithm is never taken.
	parts := strings.Split(raw, ".")
	hs := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + parts[1] + "." + parts[2]
	if _, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: hs, Backend: true}); !errors.Is(err, partners.ErrRefused) {
		t.Fatalf("HS256: got %v", err)
	}
}

func TestARotatedKeyIsFetchedAtMostOnceAMinute(t *testing.T) {
	ctx := context.Background()
	f := setup(t, nil)
	verify := func() error {
		_, err := f.adapter.Verify(ctx, f.partner, partners.Proof{Raw: f.op.IDToken(map[string]any{"sub": "k"}), Backend: true})
		return err
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	// The provider rotates: the new kid is fetched.
	f.op.Rotate()
	f.clock.Advance(2 * time.Minute)
	if err := verify(); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	// Rotating again at once: unknown kids don't refetch within a minute.
	f.op.Rotate()
	calls := f.client.Calls()
	if err := verify(); reason(err) != partners.ReasonBadSignature {
		t.Fatalf("within a minute: got %v", err)
	}
	if f.client.Calls() != calls {
		t.Fatal("refetched keys within a minute")
	}
	f.clock.Advance(time.Minute)
	if err := verify(); err != nil {
		t.Fatalf("a minute later: %v", err)
	}
}

func TestKnownKeysOutliveAnOutage(t *testing.T) {
	f := setup(t, nil)
	raw := func() string { return f.op.IDToken(map[string]any{"sub": "k"}) }
	if _, err := f.adapter.Verify(context.Background(), f.partner, partners.Proof{Raw: raw(), Backend: true}); err != nil {
		t.Fatal(err)
	}
	f.srv.Close()
	f.clock.Advance(2 * time.Hour) // past the key and discovery caches
	if _, err := f.adapter.Verify(context.Background(), f.partner, partners.Proof{Raw: raw(), Backend: true}); err != nil {
		t.Fatalf("with last good keys: %v", err)
	}
}

func TestASlowProviderIsUnavailable(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the client timeout")
	}
	f := setup(t, nil)
	f.op.Slow(partners.CallTimeout + time.Second)
	if _, err := f.adapter.Check(context.Background(), f.partner); !errors.Is(err, partners.ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestCheckAndSettings(t *testing.T) {
	ctx := context.Background()
	f := setup(t, nil)
	found, err := f.adapter.Check(ctx, f.partner)
	if err != nil || found["token_endpoint"] != f.srv.URL+"/token" {
		t.Fatalf("check: %v, %v", found, err)
	}
	// Discovery naming another issuer is refused, as the issuer setting.
	other := f.partner
	other.Settings = map[string]string{"issuer": f.srv.URL + "/", "client_id": "t10-client"}
	var setting *partners.SettingError
	if _, err := f.adapter.Check(ctx, other); !errors.As(err, &setting) || setting.Setting != "settings.issuer" {
		t.Fatalf("issuer mismatch: got %v", err)
	}
	for name, settings := range map[string]map[string]string{
		"settings.issuer":     {"issuer": "not a url", "client_id": "c"},
		"settings.client_id":  {"issuer": "https://op.example"},
		"settings.token_auth": {"issuer": "https://op.example", "client_id": "c", "token_auth": "private_key_jwt"},
		"settings.max_age":    {"issuer": "https://op.example", "client_id": "c", "max_age": "3600"},
	} {
		if err := f.adapter.Validate(ctx, settings, nil); !errors.As(err, &setting) || setting.Setting != name {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestAProviderNeverReachedIsTriedOnceAMinute(t *testing.T) {
	ctx := context.Background()
	f := setup(t, nil)
	keys := NewKeys(f.client, f.clock.Now)
	dead := "https://127.0.0.1:1/jwks"
	if _, err := keys.Key(ctx, dead, "k", "ES256"); !errors.Is(err, partners.ErrUnavailable) {
		t.Fatalf("first try: %v", err)
	}
	calls := f.client.Calls()
	if _, err := keys.Key(ctx, dead, "k", "ES256"); !errors.Is(err, partners.ErrUnavailable) || f.client.Calls() != calls {
		t.Fatalf("second try within a minute: %v, calls %d -> %d", err, calls, f.client.Calls())
	}
}

func TestAKeyPinnedToAnAlgorithm(t *testing.T) {
	ctx := context.Background()
	f := setup(t, nil)
	keys := NewKeys(f.client, f.clock.Now)
	url := f.srv.URL + "/jwks"
	// The fake publishes its key with alg ES256.
	if _, err := keys.Key(ctx, url, "", "ES256"); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Key(ctx, url, "", "ES384"); reason(err) != partners.ReasonBadSignature {
		t.Fatalf("another algorithm: got %v", err)
	}
}
