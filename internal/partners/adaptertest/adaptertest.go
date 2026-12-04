// Package adaptertest holds the checks every partner adapter must pass,
// whatever its protocol. builtin's test runs them over every registered adapter,
// so an adapter added without a fake partner fails CI.
package adaptertest

import (
	"context"
	"errors"

	"auth-server/internal/partners"
)

// T is the part of testing.TB the checks use, so a test can watch them fail.
type T interface {
	Helper()
	Errorf(format string, args ...any)
	Logf(format string, args ...any)
}

// Fake is an adapter's fake partner: proofs it can make on demand.
type Fake struct {
	// Partner is configured for the adapter, with its secrets opened.
	Partner partners.Partner
	// Valid is a fresh proof for subject.
	Valid func(subject string) partners.Proof
	// Expired is a proof for subject that's too old.
	Expired func(subject string) partners.Proof
	// NoSubject is a valid proof whose claims hold no subject.
	NoSubject func() partners.Proof
	// ForOther is a valid proof for subject, made for another partner.
	ForOther func(subject string) partners.Proof
	// Down makes the partner unreachable. Nil means the adapter calls no one,
	// and the check doesn't apply.
	Down func()
	// Client is the guarded client the adapter was built with, when it calls the partner.
	Client *partners.Client
	// SingleUseByPartner means the partner's protocol makes each proof
	// single-use, so a Verified may have no replay key.
	SingleUseByPartner bool
}

// Run checks one adapter against its fake partner.
func Run(t T, a partners.Adapter, f Fake) {
	t.Helper()
	ctx := context.Background()
	identity := func(v partners.Verified) (partners.Identity, error) {
		return f.Partner.ClaimMap.Over(a.DefaultClaims()).Identity(v.Claims)
	}
	reason := func(err error) string { return partners.ReasonOf(err) }

	// A valid proof reads its subject, and names a key the core can refuse a second time.
	v, err := a.Verify(ctx, f.Partner, f.Valid("k-1001"))
	if err != nil {
		t.Errorf("%s: valid proof refused: %v", a.Kind(), err)
		return
	}
	if id, err := identity(v); err != nil || id.Subject != "k-1001" {
		t.Errorf("%s: valid proof read as %q, %v; want subject k-1001", a.Kind(), id.Subject, err)
	}
	if v.ReplayKey == "" && !f.SingleUseByPartner {
		t.Errorf("%s: a valid proof has no replay key", a.Kind())
	}
	if v.ExpiresAt.IsZero() {
		t.Errorf("%s: a valid proof has no expiry, so its replay key would never be purged", a.Kind())
	}

	// The same proof again names the same key, so the core refuses it as replayed.
	same := f.Valid("k-1002")
	first, err1 := a.Verify(ctx, f.Partner, same)
	second, err2 := a.Verify(ctx, f.Partner, same)
	if err1 == nil && err2 == nil && !f.SingleUseByPartner && (first.ReplayKey == "" || first.ReplayKey != second.ReplayKey) {
		t.Errorf("%s: a proof used twice names different replay keys %q and %q", a.Kind(), first.ReplayKey, second.ReplayKey)
	}
	// Two proofs never share a key, or one person's arrival would refuse another's.
	if other, err := a.Verify(ctx, f.Partner, f.Valid("k-1003")); err == nil && err1 == nil && other.ReplayKey != "" && other.ReplayKey == first.ReplayKey {
		t.Errorf("%s: two proofs share replay key %q", a.Kind(), other.ReplayKey)
	}

	if _, err := a.Verify(ctx, f.Partner, f.Expired("k-1001")); reason(err) != partners.ReasonExpired {
		t.Errorf("%s: expired proof: got %v, want refused as %s", a.Kind(), err, partners.ReasonExpired)
	}

	if _, err := a.Verify(ctx, f.Partner, f.ForOther("k-1001")); !errors.Is(err, partners.ErrRefused) {
		t.Errorf("%s: a proof for another partner: got %v, want refused", a.Kind(), err)
	}

	if v, err := a.Verify(ctx, f.Partner, f.NoSubject()); err == nil {
		if _, err := identity(v); reason(err) != partners.ReasonNoSubject {
			t.Errorf("%s: no subject: got %v, want refused as %s", a.Kind(), err, partners.ReasonNoSubject)
		}
	} else if reason(err) != partners.ReasonNoSubject && reason(err) != partners.ReasonMalformed {
		t.Errorf("%s: no subject: got %v, want refused as %s", a.Kind(), err, partners.ReasonNoSubject)
	}

	if f.Down == nil {
		t.Logf("%s: calls no partner, so 'partner down' and 'guarded client' don't apply", a.Kind())
		return
	}
	if f.Client == nil || f.Client.Calls() == 0 {
		t.Errorf("%s: calls a partner, but not through the guarded client", a.Kind())
	}
	f.Down()
	if _, err := a.Verify(ctx, f.Partner, f.Valid("k-1004")); !errors.Is(err, partners.ErrUnavailable) {
		t.Errorf("%s: partner down: got %v, want ErrUnavailable", a.Kind(), err)
	}
}
