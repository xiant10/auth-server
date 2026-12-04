// Package partners lets a tenant trust partners that have already signed people
// in. An Adapter is the only code that knows a partner's protocol: it checks the
// partner's proof and answers raw claims. A claim map turns those into one
// Identity, and everything after that (links, new users, sessions, audit) is the
// same for every partner, in identity.PartnerSignIn.
//
// Adding a way to sign in is one adapter: implement Adapter, add it in
// builtin.Registry, give it
// a fake partner and pass the shared checks in adaptertest. Nothing else changes.
package partners

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"time"
)

// Rules for new users.
const (
	NewUsersCreate     = "create"
	NewUsersLinkedOnly = "linked_only"
)

// Partner statuses.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// Partner is one partner a tenant trusts.
type Partner struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	Adapter  string `json:"adapter"`
	// Settings are the adapter's, as strings. Secret ones aren't here.
	Settings   map[string]string `json:"settings"`
	ClaimMap   ClaimMap          `json:"claim_map"`
	NewUsers   string            `json:"new_users"`
	Allow      Allow             `json:"allow"`
	VouchesMFA bool              `json:"vouches_mfa"`
	Status     string            `json:"status"`
	// Secrets says which secret settings are set, and when. Values never leave the store.
	Secrets   map[string]SecretState `json:"secrets"`
	CreatedAt time.Time              `json:"created_at"`
	UpdatedAt time.Time              `json:"updated_at"`

	// secrets holds the opened values while an adapter works. Never serialized.
	secrets map[string]string
}

// Secret is an opened secret setting, for the adapter's use only.
func (p Partner) Secret(name string) string { return p.secrets[name] }

// WithSecrets returns p holding opened secrets, for tests and the store.
func (p Partner) WithSecrets(s map[string]string) Partner {
	p.secrets = maps.Clone(s)
	return p
}

// SecretState is what may be said about a secret: that it's set, and when.
type SecretState struct {
	Set   bool      `json:"set"`
	SetAt time.Time `json:"set_at,omitzero"`
}

// Allow limits who a create partner may make an account for.
type Allow struct {
	// EmailDomains, when set, must hold the identity's email domain.
	EmailDomains []string `json:"email_domains,omitempty"`
	// Claims must each have this value in the partner's raw claims.
	Claims map[string]string `json:"claims,omitempty"`
}

// Identity is a partner's person, whatever adapter read them.
type Identity struct {
	Subject string         `json:"subject"`
	Email   string         `json:"email,omitempty"`
	Name    string         `json:"name,omitempty"`
	Phone   string         `json:"phone,omitempty"`
	AMR     []string       `json:"amr,omitempty"`
	Claims  map[string]any `json:"-"`
}

// Proof is what a hand-over carries: the request's parameters, and for a
// backend the raw proof string.
type Proof struct {
	// Values are the query or form parameters, or a backend proof parsed as a query string.
	Values url.Values
	// Raw is the backend's proof as sent.
	Raw string
	// Pending is the state a Starter saved, on a callback.
	Pending *Pending
	// Callback is the callback URL the Starter gave the partner, on a callback.
	Callback string
	// Backend is set when the proof came to the token endpoint, not a browser.
	Backend bool
}

// Pending is what a Starter keeps while the browser is at the partner.
type Pending struct {
	Nonce, Verifier, ReturnTo, Invite string
}

// Verified is an adapter's answer: the partner's raw claims, and how long the
// proof could be used, so the core can refuse it a second time.
type Verified struct {
	Claims map[string]any
	// ReplayKey is unique to this proof for this partner: a nonce, jti or hash.
	// Empty means the adapter's protocol already makes it single-use.
	ReplayKey string
	// ExpiresAt is when the proof would stop working anyway.
	ExpiresAt time.Time
}

// ProofPlace is where a browser may carry a proof to the launch route.
type ProofPlace int

const (
	// ProofStart means the adapter sends the browser to the partner first, and
	// the proof comes back to the callback.
	ProofStart ProofPlace = iota
	// ProofPostOnly is for bearer tokens, which stay usable after we use them,
	// so they never travel in a URL.
	ProofPostOnly
	// ProofGetOrPost is for proofs made to travel in a redirect, single-use and short-lived.
	ProofGetOrPost
)

// Setting describes one of an adapter's settings, for the admin API and Workbench's form.
type Setting struct {
	Name     string            `json:"name"`
	Type     string            `json:"type"` // string, url, text, enum, number, list
	Required bool              `json:"required"`
	Secret   bool              `json:"secret"`
	Options  []string          `json:"options,omitempty"`
	Default  string            `json:"default,omitempty"`
	Labels   map[string]string `json:"labels"` // by language: en, zh
}

// Adapter knows one way a partner proves who someone is.
type Adapter interface {
	Kind() string
	Labels() map[string]string
	Settings() []Setting
	// DefaultClaims are the paths a partner's claim map starts from.
	DefaultClaims() ClaimMap
	BrowserProof() ProofPlace
	// Validate checks settings and secrets on save. secrets holds only those being set.
	Validate(ctx context.Context, settings, secrets map[string]string) error
	// Check tries a partner's configuration without signing anyone in.
	Check(ctx context.Context, p Partner) (map[string]any, error)
	// Verify checks a proof the partner's way.
	Verify(ctx context.Context, p Partner, in Proof) (Verified, error)
}

// StartRequest is a browser about to be sent to the partner.
type StartRequest struct {
	// Callback is where the partner sends the browser back; State binds it to this browser.
	Callback, State string
	// Hint is a login_hint the launch carried.
	Hint string
}

// Starter is an adapter that sends the browser to the partner first. It fills
// pending with what its callback will need (a nonce, a PKCE verifier).
type Starter interface {
	Start(ctx context.Context, p Partner, req StartRequest, pending *Pending) (redirect string, err error)
}

// Refusal reasons, for the audit. The caller sees only the error class.
const (
	ReasonBadSignature   = "bad_signature"
	ReasonExpired        = "expired"
	ReasonReplayed       = "replayed"
	ReasonNoSubject      = "no_subject"
	ReasonMalformed      = "malformed"
	ReasonWrongPartner   = "wrong_partner"
	ReasonRejected       = "rejected_by_partner"
	ReasonUnavailable    = "partner_unavailable"
	ReasonPartnerOff     = "partner_disabled"
	ReasonNotLinked      = "not_linked"
	ReasonMFA            = "mfa_required"
	ReasonInactiveMember = "inactive_member"
)

// ErrRefused is a proof that didn't pass. The caller sees invalid_grant.
var ErrRefused = errors.New("proof refused")

// ErrUnavailable is a partner that couldn't be reached. The caller sees 503 and may retry.
var ErrUnavailable = errors.New("partner unavailable")

// ErrInvalidSettings is a setting an adapter won't take.
var ErrInvalidSettings = errors.New("invalid partner settings")

// Refused wraps ErrRefused with the reason the audit records.
type Refused struct{ Reason string }

func (r *Refused) Error() string        { return "proof refused: " + r.Reason }
func (r *Refused) Is(target error) bool { return target == ErrRefused }

// Refuse returns a refusal for reason.
func Refuse(reason string) error { return &Refused{Reason: reason} }

// Unavailable returns ErrUnavailable with detail for the log, never the caller.
func Unavailable(detail string) error { return fmt.Errorf("%w: %s", ErrUnavailable, detail) }

// Invalid returns ErrInvalidSettings naming the setting.
func Invalid(setting, why string) error {
	return &SettingError{Setting: setting, Why: why}
}

// SettingError names the setting that was refused, so a form can show it there.
type SettingError struct{ Setting, Why string }

func (e *SettingError) Error() string        { return e.Setting + ": " + e.Why }
func (e *SettingError) Is(target error) bool { return target == ErrInvalidSettings }

// ReasonOf is the audit reason of err.
func ReasonOf(err error) string {
	var r *Refused
	if errors.As(err, &r) {
		return r.Reason
	}
	if errors.Is(err, ErrUnavailable) {
		return ReasonUnavailable
	}
	return "error"
}

// Env is what an adapter is built with: the guarded client is the only way it
// may reach a partner.
type Env struct {
	Client *Client
	// DevMode allows http partners on private addresses, and the fake partners.
	DevMode bool
	// Now is the clock, for tests.
	Now func() time.Time
}

// Registry holds the adapters a server offers, built once at start.
type Registry struct {
	adapters map[string]Adapter
}

// NewRegistry holds the given adapters. Two of one kind panic, at start.
func NewRegistry(adapters ...Adapter) *Registry {
	r := &Registry{adapters: map[string]Adapter{}}
	for _, a := range adapters {
		if _, ok := r.adapters[a.Kind()]; ok {
			panic("partners: adapter registered twice: " + a.Kind())
		}
		r.adapters[a.Kind()] = a
	}
	return r
}

// Lookup finds an adapter by kind.
func (r *Registry) Lookup(kind string) (Adapter, bool) {
	a, ok := r.adapters[kind]
	return a, ok
}

// Kinds lists the adapters, sorted.
func (r *Registry) Kinds() []string { return slices.Sorted(maps.Keys(r.adapters)) }

// SecretNames are an adapter's secret settings.
func SecretNames(a Adapter) []string {
	var names []string
	for _, s := range a.Settings() {
		if s.Secret {
			names = append(names, s.Name)
		}
	}
	return names
}
