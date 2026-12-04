-- Partner sign-in: a partner a tenant trusts hands it people it has already
-- signed in. An adapter reads the partner's proof, and everything after that is
-- shared. See docs/design.md, "Partner sign-in".

CREATE TABLE auth.partners (
    id          text PRIMARY KEY,
    tenant_id   text NOT NULL REFERENCES auth.tenants (id),
    name        text NOT NULL CHECK (name <> ''),
    adapter     text NOT NULL,
    -- The adapter's own settings, never a secret.
    settings    jsonb NOT NULL DEFAULT '{}',
    claim_map   jsonb NOT NULL DEFAULT '{}',
    new_users   text NOT NULL CHECK (new_users IN ('create', 'linked_only')),
    -- email_domains and required claim values, for new users under create.
    allow       jsonb NOT NULL DEFAULT '{}',
    vouches_mfa boolean NOT NULL DEFAULT false,
    status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX partners_tenant ON auth.partners (tenant_id);
-- An audience names one partner, so a token meant for one can't sign in at another.
CREATE UNIQUE INDEX partners_audience ON auth.partners ((settings ->> 'audience')) WHERE settings ->> 'audience' IS NOT NULL;

-- The settings an adapter marks secret, sealed with the TOTP key. They're never answered.
CREATE TABLE auth.partner_secrets (
    partner_id text NOT NULL REFERENCES auth.partners (id),
    name       text NOT NULL,
    ciphertext bytea NOT NULL,
    set_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (partner_id, name)
);

-- One account per partner subject, and one subject per account, per partner.
-- Removing a link keeps the row, for the audit trail.
CREATE TABLE auth.partner_links (
    id         text PRIMARY KEY,
    partner_id text NOT NULL REFERENCES auth.partners (id),
    subject    text NOT NULL CHECK (subject <> ''),
    user_id    text NOT NULL REFERENCES auth.users (id),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    removed_at timestamptz
);
CREATE UNIQUE INDEX partner_links_subject ON auth.partner_links (partner_id, subject) WHERE removed_at IS NULL;
CREATE UNIQUE INDEX partner_links_user ON auth.partner_links (partner_id, user_id) WHERE removed_at IS NULL;

-- Proofs already used: a nonce, a jti or a token's hash, until it would have expired anyway.
CREATE TABLE auth.partner_proofs (
    partner_id text NOT NULL REFERENCES auth.partners (id),
    key        text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (partner_id, key)
);

-- A browser sent to the partner, waiting to come back: state, nonce and PKCE, used once.
CREATE TABLE auth.partner_pending (
    state_hash bytea PRIMARY KEY,
    partner_id text NOT NULL REFERENCES auth.partners (id),
    nonce      text NOT NULL DEFAULT '',
    verifier   text NOT NULL DEFAULT '',
    return_to  text NOT NULL DEFAULT '',
    invite     text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL
);

-- A session a partner started, and every session made from it, carry its link:
-- it pins the tenant, keeps platform rights off, and ends with the link.
-- partner_mfa is a second factor the partner vouched for: it meets a tenant's
-- require_mfa, but never counts as t10's own.
ALTER TABLE auth.sessions
    ADD COLUMN partner_link_id text REFERENCES auth.partner_links (id),
    ADD COLUMN partner_mfa boolean NOT NULL DEFAULT false;
CREATE INDEX sessions_partner_link ON auth.sessions (partner_link_id) WHERE partner_link_id IS NOT NULL;

-- An invitation may name a partner: arriving through it accepts the invitation and links.
ALTER TABLE auth.invitations ADD COLUMN partner_id text REFERENCES auth.partners (id);
