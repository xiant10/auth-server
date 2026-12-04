package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"auth-server/internal/audit"
	"auth-server/internal/db"
	"auth-server/internal/ids"
	"auth-server/internal/partners"
)

const (
	// partnerClientPrefix names the sessions a partner's backend holds: partner:<id>.
	partnerClientPrefix = "partner:"
	// partnerSignInsPerMinute is how many hand-overs one partner may make a minute.
	partnerSignInsPerMinute = 600
	// partnerDenialsAuditedPerMinute caps the refusals one partner writes to the audit log.
	partnerDenialsAuditedPerMinute = 120
)

// Partner sign-in errors, beyond the adapter's refusals.
var (
	// ErrNotLinked is a subject with no account, which the partner's rule doesn't let us make.
	ErrNotLinked = errors.New("not linked")
	// ErrPartnerTenant is a partner session asking for another tenant.
	ErrPartnerTenant = errors.New("a partner session stays in its partner's tenant")
	// ErrPartnerMember is a linked account that's suspended or no longer a member.
	ErrPartnerMember = errors.New("no active membership in the partner's tenant")
)

// PartnerDirectory is what partner sign-in needs from the directory: adding a
// member, and spending an invitation that names the partner.
type PartnerDirectory interface {
	Join(ctx context.Context, tx pgx.Tx, actor, tenantID, userID, role string) error
	AcceptPartnerInvitation(ctx context.Context, tx pgx.Tx, actor, token, partnerID, userID string) error
}

// PartnerArrival is a hand-over the partner's adapter has verified.
type PartnerArrival struct {
	Partner  partners.Partner
	Verified partners.Verified
	// Invite is an invitation naming this partner, if the launch carried one.
	Invite string
	// Browser starts a cookie session; otherwise a session the partner's backend refreshes.
	Browser bool
	IP      string
}

// PartnerResult is the session a hand-over started.
type PartnerResult struct {
	UserID, TenantID, SessionID string
	// Cookie is the browser session's value, when Browser.
	Cookie string
	// Tokens are the backend's, when not Browser.
	Tokens Tokens
	// CreatedUser is set when this arrival made the account.
	CreatedUser bool
}

// PartnerSignIn is the core every adapter shares: replay guard, link or new
// user, membership and second-factor checks, the session, and the audit. Every
// refusal is audited with its reason; the caller learns only its class.
func (s *Service) PartnerSignIn(ctx context.Context, dir PartnerDirectory, adapter partners.Adapter, a PartnerArrival) (PartnerResult, error) {
	p := a.Partner
	id, err := p.ClaimMap.Over(adapter.DefaultClaims()).Identity(a.Verified.Claims)
	if err != nil {
		s.denyPartner(ctx, p, "", err)
		return PartnerResult{}, err
	}
	if err := s.allow(ctx, "partner:"+p.ID, Limit{Max: partnerSignInsPerMinute, Window: time.Minute}); err != nil {
		s.denyPartner(ctx, p, id.Subject, err)
		return PartnerResult{}, err
	}
	var result PartnerResult
	// Two first arrivals of one new subject race on the link's unique index; the
	// loser runs again and finds the winner's link.
	for attempt := 0; ; attempt++ {
		result, err = s.partnerSignInOnce(ctx, dir, p, id, a)
		if errors.Is(err, partners.ErrConflict) && attempt == 0 {
			continue
		}
		break
	}
	if err != nil {
		s.denyPartner(ctx, p, id.Subject, err)
		return PartnerResult{}, err
	}
	return result, nil
}

func (s *Service) partnerSignInOnce(ctx context.Context, dir PartnerDirectory, p partners.Partner, id partners.Identity, a PartnerArrival) (PartnerResult, error) {
	actor := "partner:" + p.ID
	var result PartnerResult
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if key := a.Verified.ReplayKey; key != "" {
			expires := a.Verified.ExpiresAt
			if expires.IsZero() {
				expires = time.Now().Add(time.Hour)
			}
			if err := partners.UseProof(ctx, tx, p.ID, key, expires); err != nil {
				return err
			}
		}
		var linkID, userID string
		err := tx.QueryRow(ctx,
			`SELECT id, user_id FROM auth.partner_links WHERE partner_id = $1 AND subject = $2 AND removed_at IS NULL`,
			p.ID, id.Subject).Scan(&linkID, &userID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if a.Invite == "" && (p.NewUsers != partners.NewUsersCreate || !p.Allow.Passes(id)) {
				return ErrNotLinked
			}
			if userID, err = s.createPartnerUser(ctx, tx, actor, p, id); err != nil {
				return err
			}
			if a.Invite != "" {
				err = dir.AcceptPartnerInvitation(ctx, tx, actor, a.Invite, p.ID, userID)
			} else {
				err = dir.Join(ctx, tx, actor, p.TenantID, userID, "member")
			}
			if err != nil {
				return err
			}
			link, err := partners.InsertLink(ctx, tx, actor, p.TenantID, p.ID, id.Subject, userID)
			if err != nil {
				return err
			}
			linkID, result.CreatedUser = link.ID, true
		case err != nil:
			return fmt.Errorf("find partner link: %w", err)
		}

		var active bool
		err = tx.QueryRow(ctx,
			`SELECT u.status = 'active' AND EXISTS (
			        SELECT 1 FROM auth.memberships m WHERE m.tenant_id = $2 AND m.user_id = u.id AND m.status = 'active')
			 FROM auth.users u WHERE u.id = $1`, userID, p.TenantID).Scan(&active)
		if err != nil {
			return fmt.Errorf("check partner member: %w", err)
		}
		if !active {
			return ErrPartnerMember
		}
		vouched := p.VouchesMFA && partners.VouchedMFA(id.AMR)
		required, err := s.tenants.TenantRequiresMFA(ctx, tx, p.TenantID)
		if err != nil {
			return err
		}
		if required && !vouched {
			return ErrMFARequired
		}

		result.UserID, result.TenantID = userID, p.TenantID
		if a.Browser {
			result.SessionID, result.Cookie, err = insertPartnerBrowserSession(ctx, tx, userID, linkID, vouched)
		} else {
			client := partnerClient(partnerClientPrefix + p.ID)
			var refresh string
			result.SessionID, refresh, err = insertClientSession(ctx, tx, client, userID, p.TenantID, nil)
			if err == nil {
				_, err = tx.Exec(ctx, "UPDATE auth.sessions SET partner_link_id = $2, partner_mfa = $3 WHERE id = $1", result.SessionID, linkID, vouched)
			}
			if err == nil {
				var access string
				var expires time.Time
				access, expires, err = s.issuer.MintPartnerAccess(userID, p.TenantID, result.SessionID, p.ID, vouched)
				result.Tokens = Tokens{Access: access, ExpiresAt: expires, Refresh: refresh}
			}
		}
		if err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{
			Actor: actor, Scope: audit.ScopeTenant(p.TenantID), Action: "partner.signin", Target: userID, Outcome: audit.Success,
			Detail: map[string]any{
				"partner": p.ID, "subject": id.Subject, "session": result.SessionID, "browser": a.Browser,
				"created_user": result.CreatedUser, "vouched_mfa": vouched,
			},
		})
	})
	return result, err
}

// createPartnerUser makes an account with no password and no sign-in names:
// it comes in through its partner, until an admin gives it a password.
func (s *Service) createPartnerUser(ctx context.Context, tx pgx.Tx, actor string, p partners.Partner, id partners.Identity) (string, error) {
	name := id.Name
	if name == "" {
		name, _, _ = strings.Cut(id.Email, "@")
	}
	if name == "" {
		name = id.Subject
	}
	displayName, err := cleanDisplayName(name)
	if err != nil {
		displayName = ""
	}
	userID := ids.New("usr")
	if _, err := tx.Exec(ctx, "INSERT INTO auth.users (id, display_name) VALUES ($1, $2)", userID, displayName); err != nil {
		return "", fmt.Errorf("insert user: %w", err)
	}
	err = audit.Write(ctx, tx, audit.Entry{
		Actor: actor, Scope: audit.ScopeTenant(p.TenantID), Action: "partner.create_user", Target: userID, Outcome: audit.Success,
		Detail: map[string]any{"partner": p.ID, "subject": id.Subject},
	})
	return userID, err
}

func insertPartnerBrowserSession(ctx context.Context, tx pgx.Tx, userID, linkID string, vouched bool) (sessionID, cookie string, err error) {
	sessionID = ids.New("ses")
	secret := randomSecret()
	now := time.Now()
	_, err = tx.Exec(ctx,
		`INSERT INTO auth.sessions (id, user_id, client_id, secret_hash, idle_expires_at, absolute_expires_at, partner_link_id, partner_mfa)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		sessionID, userID, browserClientID, hashSecret(secret), now.Add(browserIdleTTL), now.Add(browserAbsoluteTTL), linkID, vouched)
	if err != nil {
		return "", "", fmt.Errorf("insert session: %w", err)
	}
	return sessionID, sessionID + "." + secret, nil
}

// partnerClient is the client a partner's backend session belongs to. It has no
// secret: its refresh token is the credential, as a public client's is.
func partnerClient(id string) Client {
	return Client{ID: id, Name: "Partner", Type: ClientPublic, IdleTTL: browserIdleTTL, AbsoluteTTL: browserAbsoluteTTL}
}

// denyPartner audits a refused hand-over with its reason. The caller sees only the class.
func (s *Service) denyPartner(ctx context.Context, p partners.Partner, subject string, cause error) {
	reason := partners.ReasonOf(cause)
	switch {
	case errors.Is(cause, ErrNotLinked):
		reason = partners.ReasonNotLinked
	case errors.Is(cause, ErrMFARequired):
		reason = partners.ReasonMFA
	case errors.Is(cause, ErrPartnerMember):
		reason = partners.ReasonInactiveMember
	case errors.Is(cause, ErrRateLimited):
		reason = "rate_limited"
	}
	// A partner ID nobody registered writes no audit row: anyone can send one.
	if p.TenantID == "" {
		slog.InfoContext(ctx, "partner sign-in for an unknown partner", "reason", reason)
		return
	}
	// Operators see refusals in the log too, since they don't read tenants'
	// audit logs. A partner that can't be reached is a warning, with what
	// failed; the subject isn't logged.
	if reason == partners.ReasonUnavailable {
		slog.WarnContext(ctx, "partner unreachable", "partner_id", p.ID, "tenant_id", p.TenantID, "cause", cause.Error())
	} else {
		slog.InfoContext(ctx, "partner sign-in refused", "partner_id", p.ID, "tenant_id", p.TenantID, "reason", reason)
	}
	// Refusals are audited up to a ceiling a minute, so a flood of bad proofs
	// can't fill the tenant's audit log.
	if s.allow(ctx, "partner-denied:"+p.ID, Limit{Max: partnerDenialsAuditedPerMinute, Window: time.Minute}) != nil {
		slog.WarnContext(ctx, "partner refusals over the audit ceiling", "partner_id", p.ID, "tenant_id", p.TenantID, "reason", reason)
		return
	}
	scope := audit.ScopeTenant(p.TenantID)
	detail := map[string]any{"partner": p.ID, "reason": reason}
	if subject != "" {
		detail["subject"] = subject
	}
	err := audit.Write(context.WithoutCancel(ctx), s.pool, audit.Entry{
		Actor: "partner:" + p.ID, Scope: scope, Action: "partner.signin", Target: p.ID, Outcome: audit.Denied, Detail: detail,
	})
	if err != nil {
		slog.ErrorContext(ctx, "audit write failed", "error", err)
	}
}

// DenyPartner audits a hand-over refused before the core, such as by the adapter.
func (s *Service) DenyPartner(ctx context.Context, p partners.Partner, cause error) {
	s.denyPartner(ctx, p, "", cause)
}

// sessionPartner is the partner a session came from.
type sessionPartner struct {
	partnerID, tenantID string
	mfa                 bool
	// live is false once the link is removed or the partner disabled.
	live bool
}

func loadSessionPartner(ctx context.Context, q db.Querier, sessionID string) (*sessionPartner, error) {
	var sp sessionPartner
	err := q.QueryRow(ctx,
		`SELECT pl.partner_id, p.tenant_id, s.partner_mfa, pl.removed_at IS NULL AND p.status = 'active'
		 FROM auth.sessions s
		 JOIN auth.partner_links pl ON pl.id = s.partner_link_id
		 JOIN auth.partners p ON p.id = pl.partner_id
		 WHERE s.id = $1`, sessionID).Scan(&sp.partnerID, &sp.tenantID, &sp.mfa, &sp.live)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load session partner: %w", err)
	}
	return &sp, nil
}

// mint signs a session's access token, with the partner's claims when it has one.
func (s *Service) mint(userID, tenantID, sessionID string, sp *sessionPartner) (string, time.Time, error) {
	if sp != nil {
		return s.issuer.MintPartnerAccess(userID, tenantID, sessionID, sp.partnerID, sp.mfa)
	}
	return s.issuer.MintAccess(userID, tenantID, sessionID)
}
