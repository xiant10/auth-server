-- Platform grants: a platform admin's own run on a platform runtime, such as
-- the SRE agent's, with no tenant. They carry the reserved tenant 'platform',
-- which no tenant may take, and their person must hold the platform role
-- instead of a membership. See docs/design.md, "Platform grants".
ALTER TABLE auth.tenants ADD CONSTRAINT tenants_not_platform CHECK (id <> 'platform') NOT VALID;

-- A tenant grant's chain stays on one membership, as before. A platform
-- grant's member_tenant is NULL, so the foreign key doesn't apply to it.
ALTER TABLE auth.agent_grants
    ADD COLUMN member_tenant text GENERATED ALWAYS AS (NULLIF(tenant_id, 'platform')) STORED;
ALTER TABLE auth.agent_grants DROP CONSTRAINT agent_grants_tenant_id_user_id_fkey;
ALTER TABLE auth.agent_grants
    ADD CONSTRAINT agent_grants_membership FOREIGN KEY (member_tenant, user_id) REFERENCES auth.memberships (tenant_id, user_id);

-- Whatever the code does, a platform grant is made for a platform admin. Each
-- mint rechecks the role, so losing it later stops the grant there.
CREATE FUNCTION auth.check_platform_grant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id = 'platform' AND NOT EXISTS (SELECT 1 FROM auth.platform_admins WHERE user_id = NEW.user_id) THEN
        RAISE EXCEPTION 'a platform grant is for a platform admin' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER agent_grants_platform BEFORE INSERT ON auth.agent_grants
    FOR EACH ROW EXECUTE FUNCTION auth.check_platform_grant();
