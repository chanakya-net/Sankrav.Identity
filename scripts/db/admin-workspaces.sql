-- Apply after scripts/db/admin.sql. Store no secret or request payload in an operation receipt.
BEGIN;
CREATE TABLE IF NOT EXISTS admin.platform_operation (
  id uuid PRIMARY KEY,
  operator_name text NOT NULL,
  request_hash bytea NOT NULL,
  recorded timestamptz NOT NULL DEFAULT clock_timestamp()
);
GRANT INSERT, SELECT ON admin.platform_operation TO identity_admin_runtime;
COMMIT;

BEGIN;
CREATE TABLE IF NOT EXISTS admin.session_decision (
  operator_id uuid NOT NULL, operation uuid NOT NULL, subject uuid NOT NULL,
  fingerprint bytea NOT NULL, target_version text NOT NULL, reason text NOT NULL,
  products text[] NOT NULL, events uuid[] NOT NULL, remaining integer NOT NULL,
  recorded timestamptz NOT NULL, PRIMARY KEY(operator_id, operation)
);
GRANT SELECT, INSERT ON admin.session_decision TO identity_admin_runtime;
CREATE INDEX IF NOT EXISTS ix_provider_subject_issued
  ON public.identity_provider_sessions(actor, created_at_utc DESC, session_id DESC);
GRANT SELECT ON public.identity_event_applications TO identity_admin_runtime;
COMMIT;
-- Apply after provider migrations and admin.sql.
BEGIN;
GRANT SELECT, INSERT ON public.identity_registration_drafts TO identity_admin_runtime;
GRANT SELECT ON public.identity_registration_revisions, public.identity_registration_activations TO identity_admin_runtime;
GRANT SELECT (draft_id,verified_at) ON public.identity_registration_verifications TO identity_admin_runtime;
CREATE TABLE IF NOT EXISTS admin.invitation_limit_history (
  client_id text NOT NULL, operator_name text NOT NULL, previous_days integer NOT NULL,
  new_days integer NOT NULL, reason text NOT NULL, recorded timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_invitation_limit_history ON admin.invitation_limit_history(client_id, recorded DESC);
GRANT SELECT, INSERT ON admin.invitation_limit_history TO identity_admin_runtime;
GRANT UPDATE (admission_held,invitation_days) ON public.identity_client_registrations TO identity_admin_runtime;
GRANT UPDATE (approver, approver_version, approval_operation, approval_reason, approved_at)
    ON public.identity_registration_drafts TO identity_admin_runtime;
COMMIT;

BEGIN;
ALTER TABLE admin.audit ADD COLUMN IF NOT EXISTS actor_id uuid;
ALTER TABLE admin.audit ADD COLUMN IF NOT EXISTS outcome text NOT NULL DEFAULT 'legacy';
CREATE INDEX IF NOT EXISTS audit_actor_position ON admin.audit(operator_name,position DESC);
CREATE INDEX IF NOT EXISTS audit_action_position ON admin.audit(action,position DESC);
CREATE INDEX IF NOT EXISTS audit_time_position ON admin.audit(recorded,position);
CREATE TABLE IF NOT EXISTS admin.audit_export (
  id uuid PRIMARY KEY, actor uuid NOT NULL, version uuid NOT NULL, filters jsonb NOT NULL,
  ceiling bigint NOT NULL, expires timestamptz NOT NULL, reason text NOT NULL
);
GRANT SELECT, INSERT ON admin.audit_export TO identity_admin_runtime;
COMMIT;

BEGIN;
GRANT SELECT, INSERT ON public.identity_session_lifetime_policy TO identity_admin_runtime;
GRANT USAGE, SELECT ON SEQUENCE public.identity_session_lifetime_policy_generation_seq TO identity_admin_runtime;
GRANT SELECT, INSERT ON public.identity_session_policy_drafts TO identity_admin_runtime;
GRANT UPDATE (approval_operation,approval_reason,approver_version) ON public.identity_session_policy_drafts TO identity_admin_runtime;
INSERT INTO admin.schema_migration(version) VALUES (3),(4) ON CONFLICT DO NOTHING;
COMMIT;

BEGIN;
CREATE UNIQUE INDEX IF NOT EXISTS ux_case_delivery_receipt
  ON public.identity_case_notices(evidence_ref) WHERE evidence_ref IS NOT NULL;
COMMIT;
