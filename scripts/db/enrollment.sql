-- Provision identity_enrollment separately. Never give these permissions to the ordinary console login.
BEGIN;
CREATE TABLE IF NOT EXISTS admin.operator_handoff (
    request_id uuid NOT NULL,
    recovery boolean NOT NULL,
    issuer uuid NOT NULL REFERENCES admin.operator_account(id),
    operation_id uuid NOT NULL UNIQUE,
    reference text NOT NULL,
    digest bytea NOT NULL UNIQUE,
    expires timestamptz NOT NULL,
    claimed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (request_id, recovery, issuer)
);
REVOKE ALL ON admin.operator_handoff FROM PUBLIC, identity_admin_runtime, identity_operator_auth;
GRANT USAGE ON SCHEMA admin TO identity_enrollment;
GRANT SELECT, INSERT, UPDATE, DELETE ON admin.operator_handoff TO identity_enrollment;
GRANT SELECT, UPDATE (state,version) ON admin.operator_account TO identity_enrollment;
GRANT SELECT ON admin.operator_invitation TO identity_enrollment;
GRANT SELECT, UPDATE (notice_at,notice_ref,activated) ON admin.operator_recovery TO identity_enrollment;
GRANT SELECT (operator_id), INSERT, UPDATE (password_hash,totp_secret) ON admin.operator_factor TO identity_enrollment;
GRANT SELECT, INSERT, UPDATE ON admin.last_factor TO identity_enrollment;
GRANT SELECT (id,operator_id,version,last_seen,revoked,created), UPDATE (revoked) ON admin.session TO identity_enrollment;
GRANT SELECT, UPDATE (consumed) ON admin.operator_proof TO identity_enrollment;
GRANT SELECT, INSERT ON admin.operator_command_receipt TO identity_enrollment;
GRANT INSERT ON admin.audit TO identity_enrollment;
COMMIT;
