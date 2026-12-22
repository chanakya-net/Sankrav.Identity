-- Apply after scripts/db/admin.sql. Store no secret or request payload in an operation receipt.
BEGIN;
CREATE TABLE IF NOT EXISTS admin.platform_operation (
  id uuid PRIMARY KEY,
  operator_name text NOT NULL,
  request_hash bytea NOT NULL,
  recorded timestamptz NOT NULL DEFAULT clock_timestamp()
);
GRANT SELECT, INSERT ON public.identity_delivery_setting TO identity_admin_runtime;
GRANT SELECT ON public.identity_delivery_observation TO identity_admin_runtime;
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
GRANT SELECT ON public.identity_registration_drafts TO identity_admin_runtime;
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

BEGIN;
GRANT SELECT, INSERT, UPDATE ON public.identity_application_setups TO identity_admin_runtime;
REVOKE INSERT ON public.identity_registration_drafts FROM identity_admin_runtime;
GRANT INSERT (id,client_id,product,base_revision,candidate,proposer,reason,recorded_at,proposer_version,setup_id,digest),
      UPDATE (cancelled_at,cancelled_by,cancellation_reason,release_by,release_version,release_at,release_operation,release_reason)
  ON public.identity_registration_drafts TO identity_admin_runtime;
GRANT SELECT, INSERT (id,draft_id,action,actor,actor_version,reason,intent_hash,requested_at,expires_at)
  ON public.identity_application_operations TO identity_admin_runtime;
COMMIT;

GRANT SELECT ON identity_products, identity_client_capabilities, identity_workload_directory,
    identity_registry_observations, identity_publication_history TO identity_admin_runtime;

-- Only the publisher can record directory decisions. Admin submits requests and independent reviews.
BEGIN;
CREATE TABLE IF NOT EXISTS admin.server_request (
    id uuid PRIMARY KEY, actor uuid NOT NULL REFERENCES admin.operator_account(id), actor_version uuid NOT NULL,
    environment text NOT NULL, workload text NOT NULL, owner text NOT NULL, public_origin text NOT NULL,
    receiver_origin text NOT NULL, certificate text NOT NULL, prior_version uuid,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), withdrawn_at timestamptz,
    seen_at timestamptz, certificate_expiry timestamptz,
    approved boolean, decided_at timestamptz, evidence text, result_version uuid, decision_hash text,
    CHECK (withdrawn_at IS NULL OR approved IS NULL)
);
CREATE INDEX IF NOT EXISTS ix_pending_server_certificate ON admin.server_request(certificate)
    WHERE approved IS NULL AND withdrawn_at IS NULL;
GRANT SELECT, INSERT (id,actor,actor_version,environment,workload,owner,public_origin,receiver_origin,certificate,prior_version),
    UPDATE (withdrawn_at) ON admin.server_request TO identity_admin_runtime;
COMMIT;

-- Independent reviews. The publisher owns check results and final decisions.
BEGIN;
ALTER TABLE admin.server_request
    ADD COLUMN IF NOT EXISTS checked_at timestamptz,
    ADD COLUMN IF NOT EXISTS check_result text,
    ADD COLUMN IF NOT EXISTS public_ips text[],
    ADD COLUMN IF NOT EXISTS private_ips text[];
CREATE TABLE IF NOT EXISTS admin.server_review (
    id uuid PRIMARY KEY, request_id uuid NOT NULL REFERENCES admin.server_request(id),
    reviewer uuid NOT NULL REFERENCES admin.operator_account(id), reviewer_version uuid NOT NULL,
    session_id uuid NOT NULL REFERENCES admin.session(id),
    approve boolean NOT NULL, evidence text NOT NULL, public_ips text[] NOT NULL, private_ips text[] NOT NULL,
    submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz, failure text
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_server_review_pending ON admin.server_review(request_id) WHERE completed_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_server_review_history ON admin.server_review(request_id,completed_at);
GRANT SELECT, INSERT (id,request_id,reviewer,reviewer_version,session_id,approve,evidence,public_ips,private_ips)
    ON admin.server_review TO identity_admin_runtime;
COMMIT;

-- Record the independent custodian even when a subsequent role change changes grant membership.
BEGIN;
CREATE TABLE IF NOT EXISTS admin.case_custody_log (
    operation_id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES public.identity_cases(id),
    actor_id uuid NOT NULL REFERENCES admin.operator_account(id), action text NOT NULL,
    reference uuid NOT NULL, recorded timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS ix_case_custody_log_participant ON admin.case_custody_log(case_id,actor_id);
GRANT SELECT(case_id,actor_id) ON admin.case_custody_log TO identity_admin_runtime;
COMMIT;

BEGIN;
CREATE TABLE IF NOT EXISTS admin.rollout (
    id uuid PRIMARY KEY, feature text NOT NULL, base text NOT NULL, enable boolean NOT NULL,
    proposer uuid NOT NULL REFERENCES admin.operator_account(id), proposer_version uuid NOT NULL,
    reason text NOT NULL, evidence text NOT NULL, created timestamptz NOT NULL DEFAULT clock_timestamp(),
    reviewer uuid REFERENCES admin.operator_account(id), reviewed timestamptz, outcome text, decision_reason text,
    CHECK (outcome IS NULL OR outcome IN ('cancel','approve','reject')),
    CHECK (reviewer IS NULL OR outcome='cancel' OR reviewer<>proposer)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_open_rollout ON admin.rollout(feature) WHERE outcome IS NULL;
GRANT SELECT, INSERT (id,feature,base,enable,proposer,proposer_version,reason,evidence),
    UPDATE (reviewer,reviewed,outcome,decision_reason) ON admin.rollout TO identity_admin_runtime;
COMMIT;

-- Only receipt timestamps. No provisioning values or binding keys.
GRANT SELECT (candidate_id,acknowledged_at) ON identity_bindings TO identity_admin_runtime;
-- An operator starts a test sign-in and reads its progress. The ticket itself is never readable here.
GRANT INSERT (id,draft_id,client_id,product,requested_by,ticket,created_at,expires_at), UPDATE (expires_at),
    SELECT (id,draft_id,created_at,expires_at,opened_at,signed_in_at,reported_at,linked_at,closed_at,delivered_at,
      finished_at,passed,failure) ON identity_application_tests TO identity_admin_runtime;
