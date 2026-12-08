-- Simulated grants: a test run of a draft, whose delegated tokens carry sim so
-- the tool gateway withholds every effect. Children always keep it, and a
-- standing grant never has it. See docs/design.md, "Simulated grants".
ALTER TABLE auth.agent_grants ADD COLUMN simulate boolean NOT NULL DEFAULT false;
ALTER TABLE auth.agent_grants ADD CONSTRAINT agent_grants_standing_not_simulated CHECK (NOT (standing AND simulate));
