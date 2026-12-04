package partners

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"auth-server/internal/audit"
	"auth-server/internal/db"
	"auth-server/internal/ids"
)

// Store errors.
var (
	ErrNotFound = errors.New("partner not found")
	// ErrConflict is an audience another partner has, or a link that already exists.
	ErrConflict = errors.New("partner conflict")
	// ErrNotMember is a link to someone outside the partner's tenant.
	ErrNotMember = errors.New("not a member of the partner's tenant")
)

// Store keeps partners, their sealed secrets and links. It never answers a secret.
type Store struct {
	pool     *pgxpool.Pool
	key      []byte
	registry *Registry
}

// NewStore builds a store. key is the 32-byte AES key secrets are sealed with.
func NewStore(pool *pgxpool.Pool, key []byte, registry *Registry) *Store {
	return &Store{pool: pool, key: key, registry: registry}
}

// Registry is the adapters this store accepts.
func (s *Store) Registry() *Registry { return s.registry }

// Input creates or changes a partner. Nil fields are left as they are.
type Input struct {
	Name     *string           `json:"name"`
	Adapter  string            `json:"adapter"`
	Settings map[string]string `json:"settings"`
	// Secrets set or replace secret settings. An empty value leaves it.
	Secrets    map[string]string `json:"secrets"`
	ClaimMap   *ClaimMap         `json:"claim_map"`
	NewUsers   *string           `json:"new_users"`
	Allow      *Allow            `json:"allow"`
	VouchesMFA *bool             `json:"vouches_mfa"`
	Status     *string           `json:"status"`
}

// Create adds a partner to a tenant.
func (s *Store) Create(ctx context.Context, actor, tenantID string, in Input) (Partner, error) {
	adapter, ok := s.registry.Lookup(in.Adapter)
	if !ok {
		return Partner{}, Invalid("adapter", "unknown adapter")
	}
	p := Partner{
		ID: ids.New("prt"), TenantID: tenantID, Adapter: in.Adapter, Settings: map[string]string{},
		NewUsers: NewUsersLinkedOnly, Status: StatusActive,
	}
	secrets, err := s.apply(ctx, adapter, &p, in, nil)
	if err != nil {
		return Partner{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO auth.partners (id, tenant_id, name, adapter, settings, claim_map, new_users, allow, vouches_mfa, status, created_by)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			p.ID, tenantID, p.Name, p.Adapter, p.Settings, p.ClaimMap, p.NewUsers, p.Allow, p.VouchesMFA, p.Status, actor)
		if err != nil {
			return translate(err, "insert partner")
		}
		if err := s.saveSecrets(ctx, tx, p.ID, secrets); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{
			Actor: actor, Scope: audit.ScopeTenant(tenantID), Action: "partner.create", Target: p.ID, Outcome: audit.Success,
			Detail: map[string]any{"adapter": p.Adapter, "new_users": p.NewUsers, "secrets": slices.Sorted(maps.Keys(secrets))},
		})
	})
	if err != nil {
		return Partner{}, err
	}
	return s.Get(ctx, tenantID, p.ID)
}

// Update changes a partner. Disabling it revokes every session it started.
func (s *Store) Update(ctx context.Context, actor, tenantID, id string, in Input) (Partner, error) {
	p, err := s.Get(ctx, tenantID, id)
	if err != nil {
		return Partner{}, err
	}
	if in.Adapter != "" && in.Adapter != p.Adapter {
		return Partner{}, Invalid("adapter", "an adapter can't change; add another partner")
	}
	adapter, ok := s.registry.Lookup(p.Adapter)
	if !ok {
		return Partner{}, Invalid("adapter", "unknown adapter")
	}
	wasActive := p.Status == StatusActive
	secrets, err := s.apply(ctx, adapter, &p, in, p.Secrets)
	if err != nil {
		return Partner{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE auth.partners SET name = $3, settings = $4, claim_map = $5, new_users = $6, allow = $7,
			        vouches_mfa = $8, status = $9, updated_at = now()
			 WHERE id = $1 AND tenant_id = $2`,
			id, tenantID, p.Name, p.Settings, p.ClaimMap, p.NewUsers, p.Allow, p.VouchesMFA, p.Status)
		if err != nil {
			return translate(err, "update partner")
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := s.saveSecrets(ctx, tx, id, secrets); err != nil {
			return err
		}
		if wasActive && p.Status == StatusDisabled {
			if err := revokePartnerSessions(ctx, tx, "pl.partner_id = $1", id); err != nil {
				return err
			}
		}
		return audit.Write(ctx, tx, audit.Entry{
			Actor: actor, Scope: audit.ScopeTenant(tenantID), Action: "partner.update", Target: id, Outcome: audit.Success,
			Detail: map[string]any{"status": p.Status, "new_users": p.NewUsers, "secrets": slices.Sorted(maps.Keys(secrets))},
		})
	})
	if err != nil {
		return Partner{}, err
	}
	return s.Get(ctx, tenantID, id)
}

// apply validates in onto p, and answers the secrets to seal.
func (s *Store) apply(ctx context.Context, adapter Adapter, p *Partner, in Input, set map[string]SecretState) (map[string]string, error) {
	if in.Name != nil {
		p.Name = strings.TrimSpace(*in.Name)
	}
	if p.Name == "" || len(p.Name) > 100 {
		return nil, Invalid("name", "1 to 100 characters")
	}
	known := map[string]Setting{}
	for _, st := range adapter.Settings() {
		known[st.Name] = st
	}
	for name, value := range in.Settings {
		st, ok := known[name]
		if !ok || st.Secret {
			return nil, Invalid("settings."+name, "not a setting of this adapter")
		}
		if value == "" {
			delete(p.Settings, name)
		} else {
			p.Settings[name] = value
		}
	}
	secrets := map[string]string{}
	for name, value := range in.Secrets {
		st, ok := known[name]
		if !ok || !st.Secret {
			return nil, Invalid("secrets."+name, "not a secret of this adapter")
		}
		if value != "" {
			secrets[name] = value
		}
	}
	for _, st := range adapter.Settings() {
		if !st.Required {
			continue
		}
		if st.Secret && secrets[st.Name] == "" && !set[st.Name].Set {
			return nil, Invalid("secrets."+st.Name, "required")
		}
		if !st.Secret && p.Settings[st.Name] == "" {
			return nil, Invalid("settings."+st.Name, "required")
		}
	}
	if in.ClaimMap != nil {
		if err := in.ClaimMap.Validate(); err != nil {
			return nil, err
		}
		p.ClaimMap = *in.ClaimMap
	}
	if in.NewUsers != nil {
		if *in.NewUsers != NewUsersCreate && *in.NewUsers != NewUsersLinkedOnly {
			return nil, Invalid("new_users", "create or linked_only")
		}
		p.NewUsers = *in.NewUsers
	}
	if in.Allow != nil {
		p.Allow = *in.Allow
	}
	if in.VouchesMFA != nil {
		p.VouchesMFA = *in.VouchesMFA
	}
	if in.Status != nil {
		if *in.Status != StatusActive && *in.Status != StatusDisabled {
			return nil, Invalid("status", "active or disabled")
		}
		p.Status = *in.Status
	}
	if err := adapter.Validate(ctx, p.Settings, secrets); err != nil {
		return nil, err
	}
	return secrets, nil
}

func (s *Store) saveSecrets(ctx context.Context, tx pgx.Tx, partnerID string, secrets map[string]string) error {
	for name, value := range secrets {
		sealed, err := seal(s.key, partnerID, name, value)
		if err != nil {
			return fmt.Errorf("seal partner secret: %w", err)
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO auth.partner_secrets (partner_id, name, ciphertext) VALUES ($1, $2, $3)
			 ON CONFLICT (partner_id, name) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, set_at = now()`,
			partnerID, name, sealed)
		if err != nil {
			return fmt.Errorf("save partner secret: %w", err)
		}
	}
	return nil
}

const partnerColumns = `p.id, p.tenant_id, p.name, p.adapter, p.settings, p.claim_map, p.new_users, p.allow, p.vouches_mfa, p.status,
	p.created_at, p.updated_at,
	COALESCE((SELECT jsonb_object_agg(s.name, s.set_at) FROM auth.partner_secrets s WHERE s.partner_id = p.id), '{}')`

func scanPartner(row pgx.Row) (Partner, error) {
	var p Partner
	var setAt map[string]time.Time
	err := row.Scan(&p.ID, &p.TenantID, &p.Name, &p.Adapter, &p.Settings, &p.ClaimMap, &p.NewUsers, &p.Allow,
		&p.VouchesMFA, &p.Status, &p.CreatedAt, &p.UpdatedAt, &setAt)
	if err != nil {
		return Partner{}, err
	}
	if p.Settings == nil {
		p.Settings = map[string]string{}
	}
	p.Secrets = map[string]SecretState{}
	for name, at := range setAt {
		p.Secrets[name] = SecretState{Set: true, SetAt: at}
	}
	return p, nil
}

// Get reads a tenant's partner, with secrets marked set but never answered.
func (s *Store) Get(ctx context.Context, tenantID, id string) (Partner, error) {
	p, err := scanPartner(s.pool.QueryRow(ctx, "SELECT "+partnerColumns+" FROM auth.partners p WHERE p.id = $1 AND p.tenant_id = $2", id, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Partner{}, ErrNotFound
	}
	if err != nil {
		return Partner{}, fmt.Errorf("load partner: %w", err)
	}
	s.markSecrets(&p)
	return p, nil
}

// markSecrets lists every secret setting, set or not, so a form can show both.
func (s *Store) markSecrets(p *Partner) {
	if a, ok := s.registry.Lookup(p.Adapter); ok {
		for _, name := range SecretNames(a) {
			if _, ok := p.Secrets[name]; !ok {
				p.Secrets[name] = SecretState{}
			}
		}
	}
}

// List reads a tenant's partners.
func (s *Store) List(ctx context.Context, tenantID string) ([]Partner, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+partnerColumns+" FROM auth.partners p WHERE p.tenant_id = $1 ORDER BY p.created_at, p.id", tenantID)
	if err != nil {
		return nil, fmt.Errorf("list partners: %w", err)
	}
	defer rows.Close()
	out := []Partner{}
	for rows.Next() {
		p, err := scanPartner(rows)
		if err != nil {
			return nil, fmt.Errorf("list partners: %w", err)
		}
		s.markSecrets(&p)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ForSignIn reads a partner by ID with its secrets opened, for its adapter. A
// disabled partner, or one in a tenant that isn't active, is refused.
func (s *Store) ForSignIn(ctx context.Context, q db.Querier, id string) (Partner, error) {
	p, err := scanPartner(q.QueryRow(ctx, "SELECT "+partnerColumns+` FROM auth.partners p
		JOIN auth.tenants t ON t.id = p.tenant_id WHERE p.id = $1 AND t.status = 'active'`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Partner{}, Refuse(ReasonWrongPartner)
	}
	if err != nil {
		return Partner{}, fmt.Errorf("load partner: %w", err)
	}
	if p.Status != StatusActive {
		// The partner comes back without secrets, so its refusal is audited in its tenant.
		return p, Refuse(ReasonPartnerOff)
	}
	opened, err := s.openSecrets(ctx, q, id)
	if err != nil {
		return Partner{}, err
	}
	return p.WithSecrets(opened), nil
}

func (s *Store) openSecrets(ctx context.Context, q db.Querier, id string) (map[string]string, error) {
	rows, err := q.Query(ctx, "SELECT name, ciphertext FROM auth.partner_secrets WHERE partner_id = $1", id)
	if err != nil {
		return nil, fmt.Errorf("load partner secrets: %w", err)
	}
	defer rows.Close()
	opened := map[string]string{}
	for rows.Next() {
		var name string
		var sealed []byte
		if err := rows.Scan(&name, &sealed); err != nil {
			return nil, fmt.Errorf("load partner secrets: %w", err)
		}
		if opened[name], err = open(s.key, id, name, sealed); err != nil {
			return nil, err
		}
	}
	return opened, rows.Err()
}

// Open reads a tenant's partner with its secrets opened, whatever its status,
// for an admin's check.
func (s *Store) Open(ctx context.Context, tenantID, id string) (Partner, error) {
	if _, err := s.Get(ctx, tenantID, id); err != nil {
		return Partner{}, err
	}
	p, err := scanPartner(s.pool.QueryRow(ctx, "SELECT "+partnerColumns+" FROM auth.partners p WHERE p.id = $1", id))
	if err != nil {
		return Partner{}, fmt.Errorf("load partner: %w", err)
	}
	opened, err := s.openSecrets(ctx, s.pool, id)
	if err != nil {
		return Partner{}, err
	}
	return p.WithSecrets(opened), nil
}

// ByAudience finds the partner a token names in its audience, for the
// standard jwt-bearer grant, which carries no partner ID.
func (s *Store) ByAudience(ctx context.Context, audiences []string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, "SELECT id FROM auth.partners WHERE settings ->> 'audience' = ANY($1) LIMIT 1", audiences).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", Refuse(ReasonWrongPartner)
	}
	return id, err
}

// UseProof records a proof as used. A second use is refused as replayed.
func UseProof(ctx context.Context, tx pgx.Tx, partnerID, key string, expires time.Time) error {
	tag, err := tx.Exec(ctx,
		`INSERT INTO auth.partner_proofs (partner_id, key, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		partnerID, key, expires)
	if err != nil {
		return fmt.Errorf("record proof: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return Refuse(ReasonReplayed)
	}
	return nil
}

// HashKey turns a whole token into a replay key, so the token isn't stored.
func HashKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return fmt.Sprintf("sha256:%x", sum)
}

// SavePending keeps a browser's state while it's at the partner, for 10 minutes.
func (s *Store) SavePending(ctx context.Context, state, partnerID string, p Pending) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO auth.partner_pending (state_hash, partner_id, nonce, verifier, return_to, invite, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, now() + interval '10 minutes')`,
		stateHash(state), partnerID, p.Nonce, p.Verifier, p.ReturnTo, p.Invite)
	if err != nil {
		return fmt.Errorf("save pending sign-in: %w", err)
	}
	return nil
}

// TakePending spends a state: it works once, for its own partner, within 10 minutes.
func (s *Store) TakePending(ctx context.Context, state, partnerID string) (Pending, error) {
	var p Pending
	err := s.pool.QueryRow(ctx,
		`DELETE FROM auth.partner_pending WHERE state_hash = $1 AND partner_id = $2 AND expires_at > now()
		 RETURNING nonce, verifier, return_to, invite`, stateHash(state), partnerID).Scan(&p.Nonce, &p.Verifier, &p.ReturnTo, &p.Invite)
	if errors.Is(err, pgx.ErrNoRows) {
		return Pending{}, Refuse(ReasonReplayed)
	}
	if err != nil {
		return Pending{}, fmt.Errorf("take pending sign-in: %w", err)
	}
	return p, nil
}

func stateHash(state string) []byte {
	sum := sha256.Sum256([]byte(state))
	return sum[:]
}

// Purge removes used proofs and abandoned sign-ins once they can't matter.
func (s *Store) Purge(ctx context.Context) error {
	for _, stmt := range []string{
		"DELETE FROM auth.partner_proofs WHERE expires_at < now() - interval '1 hour'",
		"DELETE FROM auth.partner_pending WHERE expires_at < now()",
	} {
		if _, err := s.pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("purge partners: %w", err)
		}
	}
	return nil
}

// Link is one partner subject held to one account.
type Link struct {
	ID        string    `json:"id"`
	PartnerID string    `json:"partner_id"`
	Subject   string    `json:"subject"`
	UserID    string    `json:"user_id"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Links lists a partner's active links.
func (s *Store) Links(ctx context.Context, tenantID, partnerID string) ([]Link, error) {
	if _, err := s.Get(ctx, tenantID, partnerID); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, partner_id, subject, user_id, created_by, created_at FROM auth.partner_links
		 WHERE partner_id = $1 AND removed_at IS NULL ORDER BY created_at, id`, partnerID)
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	defer rows.Close()
	out := []Link{}
	for rows.Next() {
		var l Link
		if err := rows.Scan(&l.ID, &l.PartnerID, &l.Subject, &l.UserID, &l.CreatedBy, &l.CreatedAt); err != nil {
			return nil, fmt.Errorf("list links: %w", err)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// AddLink holds a subject to a member of the partner's tenant.
func (s *Store) AddLink(ctx context.Context, actor, tenantID, partnerID, subject, userID string) (Link, error) {
	if _, err := s.Get(ctx, tenantID, partnerID); err != nil {
		return Link{}, err
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return Link{}, Invalid("subject", "required")
	}
	var l Link
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var member bool
		err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM auth.memberships WHERE tenant_id = $1 AND user_id = $2 AND status = 'active')`,
			tenantID, userID).Scan(&member)
		if err != nil {
			return fmt.Errorf("check member: %w", err)
		}
		if !member {
			return ErrNotMember
		}
		l, err = InsertLink(ctx, tx, actor, tenantID, partnerID, subject, userID)
		return err
	})
	return l, err
}

// InsertLink adds a link inside tx. The unique indexes hold one subject to one account.
func InsertLink(ctx context.Context, tx pgx.Tx, actor, tenantID, partnerID, subject, userID string) (Link, error) {
	l := Link{ID: ids.New("plk"), PartnerID: partnerID, Subject: subject, UserID: userID, CreatedBy: actor, CreatedAt: time.Now()}
	_, err := tx.Exec(ctx,
		`INSERT INTO auth.partner_links (id, partner_id, subject, user_id, created_by) VALUES ($1, $2, $3, $4, $5)`,
		l.ID, partnerID, subject, userID, actor)
	if err != nil {
		return Link{}, translate(err, "insert link")
	}
	err = audit.Write(ctx, tx, audit.Entry{
		Actor: actor, Scope: audit.ScopeTenant(tenantID), Action: "partner.link", Target: l.ID, Outcome: audit.Success,
		Detail: map[string]any{"partner": partnerID, "subject": subject, "user": userID},
	})
	return l, err
}

// RemoveLink ends a link and every session it started.
func (s *Store) RemoveLink(ctx context.Context, actor, tenantID, partnerID, subject string) error {
	if _, err := s.Get(ctx, tenantID, partnerID); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx,
			`UPDATE auth.partner_links SET removed_at = now() WHERE partner_id = $1 AND subject = $2 AND removed_at IS NULL RETURNING id`,
			partnerID, subject).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("remove link: %w", err)
		}
		if err := revokePartnerSessions(ctx, tx, "pl.id = $1", id); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{
			Actor: actor, Scope: audit.ScopeTenant(tenantID), Action: "partner.unlink", Target: id, Outcome: audit.Success,
			Detail: map[string]any{"partner": partnerID, "subject": subject},
		})
	})
}

// revokePartnerSessions ends the sessions started through matching links.
func revokePartnerSessions(ctx context.Context, tx pgx.Tx, where, arg string) error {
	_, err := tx.Exec(ctx,
		`UPDATE auth.sessions s SET revoked_at = now() FROM auth.partner_links pl
		 WHERE s.partner_link_id = pl.id AND s.revoked_at IS NULL AND `+where, arg)
	if err != nil {
		return fmt.Errorf("revoke partner sessions: %w", err)
	}
	return nil
}

func translate(err error, what string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrConflict
	}
	return fmt.Errorf("%s: %w", what, err)
}
