-- Apply as identity_deployer after admin-workspaces.sql with identity_case_custody already provisioned.
BEGIN;
GRANT USAGE ON SCHEMA public,admin TO identity_case_custody;
-- Row locks require UPDATE on at least one column. Keep the lock columns free of user data.
ALTER TABLE admin.operator_account ADD COLUMN IF NOT EXISTS custody_lock boolean;
ALTER TABLE admin.session ADD COLUMN IF NOT EXISTS custody_lock boolean;
ALTER TABLE public."AspNetUsers" ADD COLUMN IF NOT EXISTS custody_lock boolean;
GRANT SELECT (id,name,version,state,grants,product_scopes), UPDATE (custody_lock) ON admin.operator_account TO identity_case_custody;
GRANT SELECT (id,operator_id,version,revoked,last_seen,created), UPDATE (custody_lock) ON admin.session TO identity_case_custody;
GRANT SELECT, UPDATE (consumed) ON admin.operator_proof TO identity_case_custody;
GRANT INSERT ON admin.audit TO identity_case_custody;
GRANT SELECT ("Id","Status",security_revision), UPDATE (custody_lock) ON public."AspNetUsers" TO identity_case_custody;
GRANT SELECT (id,actor,purpose,state,revision) ON public.account_contact TO identity_case_custody;
GRANT SELECT, INSERT ON public.identity_case_evidence, public.identity_case_authorizations,
    public.identity_case_operations,admin.case_custody_log TO identity_case_custody;
GRANT SELECT ON public.identity_case_decisions, public.identity_case_proposals TO identity_case_custody;
GRANT SELECT, UPDATE (attempt_count,last_attempt,evidence_ref,evidence_at,due_at) ON public.identity_case_notices TO identity_case_custody;
GRANT SELECT, INSERT (id,actor,kind,state,security_revision,created_at,updated_at), UPDATE (state,version,updated_at)
    ON public.identity_cases TO identity_case_custody;
GRANT SELECT, INSERT ON public.identity_case_dependencies TO identity_case_custody;
GRANT SELECT (actor,product,state,protected_history) ON public.identity_product_links TO identity_case_custody;
GRANT SELECT (subject,product,revoked_at_utc) ON public.identity_session_client_bindings TO identity_case_custody;
GRANT INSERT ON public.account_event,public.account_audit TO identity_case_custody;
GRANT SELECT (id), INSERT ON public.identity_event_outbox TO identity_case_custody;
GRANT SELECT, INSERT, UPDATE (last_position,updated_at_utc) ON public.identity_product_stream_counters TO identity_case_custody;
CREATE UNIQUE INDEX IF NOT EXISTS ux_custody_receipt_ref ON admin.case_custody_log(reference)
    WHERE action IN ('delivered','failed');
COMMIT;
