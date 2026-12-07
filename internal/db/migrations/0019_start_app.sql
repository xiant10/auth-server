-- Where someone starts after signing in: a module with an app, 'workbench', or
-- empty for no choice. A person's choice wins over their tenant's, which wins over
-- the deployment's AUTH_DEFAULT_APP. Checked against the catalog when written, and
-- skipped when read if it no longer names an app the person can use.
ALTER TABLE auth.users ADD COLUMN start_app text NOT NULL DEFAULT '';
ALTER TABLE auth.tenants ADD COLUMN start_app text NOT NULL DEFAULT '';
