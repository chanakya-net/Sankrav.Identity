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
GRANT USAGE ON SCHEMA admin, public TO identity_admin_runtime;
GRANT SELECT, INSERT, UPDATE ON admin.session, admin.last_factor TO identity_admin_runtime;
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
GRANT UPDATE (disabled,updated_by,updated_at_utc) ON identity_client_registrations TO identity_admin_runtime;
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
COMMIT;
