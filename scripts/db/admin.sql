-- Apply independently after the provider schema. Provision identity_admin_runtime separately.
BEGIN;
CREATE SCHEMA IF NOT EXISTS admin;
REVOKE ALL ON SCHEMA admin FROM PUBLIC;
CREATE TABLE IF NOT EXISTS admin.session (
  id uuid PRIMARY KEY, digest bytea NOT NULL UNIQUE, operator_name text NOT NULL, version uuid NOT NULL,
  created timestamptz NOT NULL, last_seen timestamptz NOT NULL, revoked timestamptz
);
CREATE TABLE IF NOT EXISTS admin.last_factor (operator_name text PRIMARY KEY, step bigint NOT NULL);
CREATE TABLE IF NOT EXISTS admin.audit (
  position bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, id uuid NOT NULL DEFAULT gen_random_uuid(),
  operator_name text NOT NULL, action text NOT NULL, detail text NOT NULL, recorded timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS admin.receipt (
  operation uuid PRIMARY KEY, operator_name text NOT NULL, command_hash bytea NOT NULL,
  account jsonb NOT NULL, deliveries uuid[] NOT NULL, recorded timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Validate the legacy table shape before marking it adopted. An incompatible manually
-- provisioned schema must be reconciled by the deployment owner.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM (VALUES
      ('session','id','uuid'),('session','digest','bytea'),('session','operator_name','text'),
      ('session','version','uuid'),('session','created','timestamp with time zone'),
      ('session','last_seen','timestamp with time zone'),('session','revoked','timestamp with time zone'),
      ('last_factor','operator_name','text'),('last_factor','step','bigint'),
      ('audit','position','bigint'),('audit','id','uuid'),('audit','operator_name','text'),
      ('audit','action','text'),('audit','detail','text'),('audit','recorded','timestamp with time zone'),
      ('receipt','operation','uuid'),('receipt','operator_name','text'),('receipt','command_hash','bytea'),
      ('receipt','account','jsonb'),('receipt','deliveries','ARRAY'),('receipt','recorded','timestamp with time zone')
    ) required(table_name,column_name,data_type)
    LEFT JOIN information_schema.columns actual ON actual.table_schema='admin'
      AND actual.table_name=required.table_name AND actual.column_name=required.column_name
    WHERE actual.data_type IS DISTINCT FROM required.data_type
  ) THEN
    RAISE EXCEPTION 'Admin legacy schema differs from reviewed adoption baseline';
  END IF;
END
$$;
GRANT USAGE ON SCHEMA admin, public TO identity_admin_runtime;
REVOKE ALL ON admin.session, admin.last_factor FROM identity_admin_runtime;
GRANT SELECT, UPDATE (last_seen,revoked) ON admin.session TO identity_admin_runtime;
GRANT SELECT, INSERT ON admin.audit, admin.receipt TO identity_admin_runtime;
GRANT SELECT ("Id",display_name,"Email","PhoneNumber","EmailConfirmed","PhoneNumberConfirmed","Status",
              "LockoutEnd",mfa_lockout_end_utc,security_revision,contact_version,"ProfileVersion"),
      UPDATE ("Status","SecurityStamp",security_revision,"UpdatedAtUtc","EmailConfirmed","PhoneNumberConfirmed",contact_version)
ON public."AspNetUsers" TO identity_admin_runtime;
GRANT SELECT, UPDATE (state,revision) ON account_contact TO identity_admin_runtime;
GRANT SELECT (actor,id,consumed), UPDATE (consumed,pending_hash) ON account_challenge TO identity_admin_runtime;
GRANT SELECT (actor,challenge), INSERT, DELETE ON account_delivery TO identity_admin_runtime;
GRANT INSERT ON account_event, account_audit, identity_session_tombstones TO identity_admin_runtime;
GRANT SELECT (session_id) ON identity_session_tombstones TO identity_admin_runtime;
GRANT SELECT ON account_audit, identity_client_registrations TO identity_admin_runtime;
GRANT UPDATE (disabled,updated_by,updated_at_utc,service_retained_during_publication)
    ON identity_client_registrations TO identity_admin_runtime;
GRANT SELECT, UPDATE (state,disconnected_at_utc,updated_at_utc) ON identity_product_links TO identity_admin_runtime;
GRANT SELECT, UPDATE (revoked_at_utc,security_revision,last_issued_at_utc) ON identity_session_client_bindings TO identity_admin_runtime;
GRANT SELECT, UPDATE (revoked_at_utc,revocation_reason,security_revision,last_seen_at_utc,amr)
ON identity_provider_sessions TO identity_admin_runtime;
GRANT SELECT, INSERT, UPDATE ON identity_product_stream_counters, identity_event_outbox, identity_delivery_controls,
  identity_key_references, identity_event_key_references, identity_feature_switches TO identity_admin_runtime;
GRANT SELECT, INSERT ON identity_feature_switch_audits TO identity_admin_runtime;

-- The operator can check whether a sign-in method remains without reading credential material.
CREATE OR REPLACE VIEW admin.login_methods AS
SELECT "Id" AS id, "PasswordHash" IS NOT NULL AS has_password FROM public."AspNetUsers";
GRANT SELECT ON admin.login_methods TO identity_admin_runtime;
-- Versioned additive adoption. Legacy sessions are intentionally not adopted as durable identities.
CREATE TABLE IF NOT EXISTS admin.schema_migration (
  version integer PRIMARY KEY, applied timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS admin.operator_account (
  id uuid PRIMARY KEY, name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 50),
  version uuid NOT NULL, state text NOT NULL CHECK (state IN ('invited','active','suspended','recovery_pending','retired')),
  protected boolean NOT NULL DEFAULT false, grants text[] NOT NULL, product_scopes text[] NOT NULL
);
ALTER TABLE admin.operator_account DROP CONSTRAINT IF EXISTS operator_account_state_check;
ALTER TABLE admin.operator_account ADD CONSTRAINT operator_account_state_check
  CHECK (state IN ('invited','active','suspended','recovery_pending','retired'));
CREATE TABLE IF NOT EXISTS admin.operator_factor (
  operator_id uuid PRIMARY KEY REFERENCES admin.operator_account(id),
  password_hash text NOT NULL, totp_secret text NOT NULL
);
ALTER TABLE admin.session ADD COLUMN IF NOT EXISTS operator_id uuid REFERENCES admin.operator_account(id);
CREATE TABLE IF NOT EXISTS admin.operator_proof (
  session_id uuid NOT NULL REFERENCES admin.session(id), operation_id uuid NOT NULL,
  grant_name text NOT NULL, intent_hash bytea NOT NULL, expires timestamptz NOT NULL,
  consumed timestamptz, PRIMARY KEY(session_id, operation_id)
);
CREATE TABLE IF NOT EXISTS admin.operator_proposal (
  id uuid PRIMARY KEY, target uuid NOT NULL REFERENCES admin.operator_account(id),
  proposer uuid NOT NULL REFERENCES admin.operator_account(id), proposer_version uuid NOT NULL,
  target_version uuid NOT NULL, action text NOT NULL CHECK (action IN ('grants','suspend','reinstate','retire')),
  grants text[] NOT NULL, product_scopes text[] NOT NULL, reason text NOT NULL,
  recorded timestamptz NOT NULL DEFAULT clock_timestamp(),
  reviewer uuid REFERENCES admin.operator_account(id), decided timestamptz,
  decision text CHECK (decision IN ('approved','rejected')), CHECK (reviewer IS NULL OR reviewer<>proposer)
);
ALTER TABLE admin.operator_proposal DROP CONSTRAINT IF EXISTS operator_proposal_independent_review;
ALTER TABLE admin.operator_proposal ADD CONSTRAINT operator_proposal_independent_review
  CHECK (proposer<>target AND (reviewer IS NULL OR reviewer<>target));
CREATE TABLE IF NOT EXISTS admin.operator_invitation (
  id uuid PRIMARY KEY, operator_id uuid NOT NULL REFERENCES admin.operator_account(id),
  proposer uuid NOT NULL REFERENCES admin.operator_account(id),
  delivery_ref text NOT NULL, expires timestamptz NOT NULL, cancelled timestamptz
);
ALTER TABLE admin.operator_invitation
  ADD COLUMN IF NOT EXISTS proposer_version uuid,
  ADD COLUMN IF NOT EXISTS reviewer uuid REFERENCES admin.operator_account(id),
  ADD COLUMN IF NOT EXISTS reviewer_version uuid,
  ADD COLUMN IF NOT EXISTS reviewed timestamptz;
ALTER TABLE admin.operator_invitation DROP CONSTRAINT IF EXISTS operator_invitation_independent_review;
ALTER TABLE admin.operator_invitation ADD CONSTRAINT operator_invitation_independent_review
  CHECK (reviewer IS NULL OR reviewer<>proposer);
CREATE UNIQUE INDEX IF NOT EXISTS operator_invitation_current
  ON admin.operator_invitation(operator_id) WHERE cancelled IS NULL;
CREATE TABLE IF NOT EXISTS admin.operator_recovery (
  id uuid PRIMARY KEY, target uuid NOT NULL REFERENCES admin.operator_account(id),
  target_version uuid NOT NULL, proposer uuid NOT NULL REFERENCES admin.operator_account(id), proposer_version uuid NOT NULL,
  incident_ref text NOT NULL, recorded timestamptz NOT NULL DEFAULT clock_timestamp(),
  reviewer uuid REFERENCES admin.operator_account(id), reviewer_version uuid, reviewed timestamptz,
  notice_ref text, notice_at timestamptz, activated timestamptz, cancelled timestamptz,
  CHECK (target<>proposer AND (reviewer IS NULL OR (reviewer<>proposer AND reviewer<>target)))
);
CREATE UNIQUE INDEX IF NOT EXISTS operator_recovery_open ON admin.operator_recovery(target)
  WHERE activated IS NULL AND cancelled IS NULL;
GRANT SELECT, INSERT ON admin.operator_recovery TO identity_admin_runtime;
GRANT UPDATE (reviewer,reviewer_version,reviewed,cancelled,target_version) ON admin.operator_recovery TO identity_admin_runtime;
CREATE TABLE IF NOT EXISTS admin.operator_command_receipt (
  actor uuid NOT NULL REFERENCES admin.operator_account(id), operation_id uuid NOT NULL,
  request_hash bytea NOT NULL, recorded timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(actor, operation_id)
);
GRANT SELECT, INSERT ON admin.operator_command_receipt TO identity_admin_runtime;
GRANT SELECT ON admin.schema_migration TO identity_admin_runtime;
GRANT SELECT, INSERT ON admin.operator_account TO identity_admin_runtime;
GRANT UPDATE (version,state,grants,product_scopes) ON admin.operator_account TO identity_admin_runtime;
REVOKE ALL ON admin.operator_factor FROM identity_admin_runtime;
GRANT USAGE ON SCHEMA admin TO identity_operator_auth;
GRANT SELECT ON admin.operator_factor, admin.operator_account TO identity_operator_auth;
GRANT UPDATE (version) ON admin.operator_account TO identity_operator_auth;
GRANT SELECT, INSERT, UPDATE ON admin.session, admin.last_factor TO identity_operator_auth;
GRANT SELECT, INSERT ON admin.operator_proof TO identity_operator_auth;
GRANT INSERT ON admin.audit TO identity_operator_auth;
REVOKE ALL ON admin.operator_proof FROM identity_admin_runtime;
GRANT SELECT, UPDATE (consumed) ON admin.operator_proof TO identity_admin_runtime;
GRANT SELECT, INSERT, UPDATE ON admin.operator_proposal, admin.operator_invitation TO identity_admin_runtime;
INSERT INTO admin.schema_migration(version) VALUES (1),(2) ON CONFLICT DO NOTHING;
-- Keys that protect operator sign-in, encrypted by Key Vault. Admin may add keys but never change or remove one.
CREATE TABLE IF NOT EXISTS admin.login_key (
  name text PRIMARY KEY, content text NOT NULL, created timestamptz NOT NULL DEFAULT clock_timestamp()
);
GRANT SELECT, INSERT ON admin.login_key TO identity_admin_runtime;
GRANT SELECT, UPDATE ON public.identity_cases TO identity_admin_runtime;
GRANT SELECT, INSERT ON public.identity_case_dependencies TO identity_admin_runtime;
GRANT SELECT, INSERT ON public.identity_case_proposals, public.identity_case_decisions,
    public.identity_case_access, public.identity_case_assignments, public.identity_case_operations TO identity_admin_runtime;
GRANT SELECT ON public.identity_case_evidence, public.identity_case_authorizations TO identity_admin_runtime;
GRANT SELECT, INSERT (case_id,version,destination,contact_revision,purpose)
    ON public.identity_case_notices TO identity_admin_runtime;
GRANT SELECT, INSERT ON public.identity_mfa_recovery_requirements TO identity_admin_runtime;
GRANT SELECT (actor,state,method), UPDATE (state,revoked_at_utc) ON public.account_factor TO identity_admin_runtime;
GRANT SELECT (actor,consumed_at_utc), UPDATE (consumed_at_utc) ON public.account_recovery_code TO identity_admin_runtime;
GRANT SELECT ("TwoFactorEnabled") ON public."AspNetUsers" TO identity_admin_runtime;
COMMIT;
