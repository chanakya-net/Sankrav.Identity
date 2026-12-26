-- Apply least-privilege runtime grants after EF Core migrations run as identity_deployer.
-- Also creates the PII-free aggregate monitoring view for identity_readonly_ops.

BEGIN;

CREATE OR REPLACE VIEW public.identity_ops_health_summary AS
SELECT
    (SELECT count(*) FROM public."AspNetUsers") AS total_accounts,
    (SELECT count(*) FROM public."OpenIddictApplications") AS registered_clients,
    (SELECT count(*) FROM public.identity_feature_switches) AS feature_switch_count,
    (SELECT count(*) FROM public.identity_key_references) AS key_reference_count,
    (SELECT count(*) FROM public.identity_delivery_sink_messages) AS captured_delivery_count;

-- Revoke broad public privileges.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- Reset grants for runtime roles before re-applying exact allowlist.
REVOKE ALL ON SCHEMA public FROM identity_host_runtime, identity_worker_runtime, identity_readonly_ops;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM identity_host_runtime, identity_worker_runtime, identity_readonly_ops;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM identity_host_runtime, identity_worker_runtime, identity_readonly_ops;

GRANT USAGE ON SCHEMA public TO identity_host_runtime, identity_worker_runtime, identity_readonly_ops;

GRANT SELECT, UPDATE (tokens,refilled,links,protections,disconnects,reviews,denials)
    ON public.identity_signal_budget TO identity_host_runtime;
GRANT SELECT ON public.identity_signal_budget TO identity_readonly_ops;

-- Host runtime: DML on domain/library tables, SELECT-only on migration history, NO DDL.
GRANT SELECT, INSERT, UPDATE, DELETE ON
    "AspNetRoles", "AspNetUsers", "AspNetRoleClaims", "AspNetUserClaims", "AspNetUserLogins",
    "AspNetUserRoles", "AspNetUserTokens", "DataProtectionKeys", "OpenIddictApplications",
    "OpenIddictScopes", "OpenIddictAuthorizations", "OpenIddictTokens",
    identity_delivery_sink_messages, identity_feature_switches, identity_feature_switch_audits,
    identity_key_references, identity_session_client_bindings, identity_provider_sessions,
    identity_product_links, identity_signal_receipts, identity_product_stream_counters,
    identity_event_outbox, identity_session_tombstones, identity_event_key_references,
    identity_delivery_controls,
    account_contact, account_quarantine, account_challenge, account_delivery,
    account_limit, account_audit, account_event, account_factor, account_recovery_code TO identity_host_runtime;
GRANT USAGE, SELECT ON SEQUENCE "DataProtectionKeys_Id_seq", "AspNetRoleClaims_Id_seq",
    "AspNetUserClaims_Id_seq" TO identity_host_runtime;
GRANT SELECT ON public."__EFMigrationsHistory" TO identity_host_runtime;

-- Append-only audit history: Host cannot rewrite or delete recorded audit rows.
REVOKE UPDATE, DELETE, TRUNCATE ON public.identity_feature_switch_audits FROM identity_host_runtime;
-- Key references roll forward only: Host cannot delete or truncate key records.
REVOKE DELETE, TRUNCATE ON public.identity_key_references FROM identity_host_runtime;
-- Client registry is deployment-seeded only: Host can read and toggle emergency disable only (no URI/scope edits).
GRANT SELECT ON public.identity_client_registrations TO identity_host_runtime;
GRANT UPDATE (disabled, updated_by, updated_at_utc, service_retained_during_publication)
    ON public.identity_client_registrations TO identity_host_runtime;

-- Worker runtime: delivery/outbox tables + read-only switches, clients, controls, event keys & migration history. Zero access to credentials/users.
GRANT SELECT ON public."__EFMigrationsHistory" TO identity_worker_runtime;
GRANT SELECT ON public.identity_feature_switches TO identity_worker_runtime;
GRANT SELECT ON public.identity_client_registrations TO identity_worker_runtime;
GRANT SELECT ON public.identity_delivery_controls TO identity_worker_runtime;
GRANT SELECT ON public.identity_event_key_references TO identity_worker_runtime;
GRANT SELECT, UPDATE ON public.identity_delivery_sink_messages TO identity_worker_runtime;
GRANT SELECT ON public.identity_delivery_setting, public.identity_delivery_deadline TO identity_worker_runtime;
GRANT SELECT, INSERT, UPDATE ON public.identity_delivery_observation TO identity_worker_runtime;
GRANT SELECT, UPDATE, DELETE ON public.identity_event_outbox TO identity_worker_runtime;
GRANT SELECT, DELETE ON public.identity_session_tombstones TO identity_worker_runtime;

-- Read-only ops: PII-free aggregate view and migration history only.
GRANT SELECT ON public."__EFMigrationsHistory" TO identity_readonly_ops;
GRANT SELECT ON public.identity_ops_health_summary TO identity_readonly_ops;

-- Security evidence and subject identifiers survive normal runtime operations.
REVOKE UPDATE, DELETE, TRUNCATE ON account_audit, account_event, account_quarantine, identity_signal_receipts FROM identity_host_runtime;
REVOKE DELETE, TRUNCATE ON "AspNetUsers", account_contact, account_factor, account_recovery_code,
    identity_provider_sessions, identity_product_links, identity_product_stream_counters,
    identity_event_outbox, identity_session_tombstones, identity_event_key_references,
    identity_delivery_controls FROM identity_host_runtime;
GRANT SELECT, UPDATE, DELETE ON account_delivery TO identity_worker_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON identity_invitation_cancellation, identity_invitation, identity_invitation_mail TO identity_host_runtime;
GRANT SELECT (id), UPDATE (outcome) ON identity_invitation_mail TO identity_worker_runtime;

-- The worker can reserve SMS attempts (including retries and notices) but cannot inspect login limits.
INSERT INTO account_limit(bucket,until_at,hits) VALUES ('dispatch:sms','-infinity',0) ON CONFLICT DO NOTHING;
CREATE OR REPLACE VIEW account_sms_budget AS
    SELECT until_at,hits FROM account_limit WHERE bucket='dispatch:sms' WITH LOCAL CHECK OPTION;
REVOKE ALL ON account_sms_budget FROM PUBLIC, identity_host_runtime, identity_readonly_ops;
GRANT SELECT, UPDATE ON account_sms_budget TO identity_worker_runtime;

GRANT SELECT, INSERT ON public.identity_event_applications TO identity_host_runtime;
GRANT SELECT (event_id), DELETE ON public.identity_event_applications TO identity_worker_runtime;
GRANT SELECT, INSERT, UPDATE (label,sign_count,backed_up,revoked)
    ON public.identity_passkey TO identity_host_runtime;
GRANT SELECT, INSERT, DELETE ON public.identity_passkey_challenge TO identity_host_runtime;

GRANT SELECT, INSERT, UPDATE ON public.identity_cases, public.identity_case_dependencies TO identity_host_runtime;

GRANT SELECT ON public.identity_session_lifetime_policy, public.identity_registration_activations TO identity_host_runtime;
GRANT SELECT, DELETE ON public.identity_mfa_recovery_requirements TO identity_host_runtime;


GRANT SELECT ON identity_registry_generation, identity_client_capabilities, identity_products,
    identity_effective_credentials, identity_bindings TO identity_host_runtime, identity_worker_runtime;
GRANT SELECT, UPDATE ON identity_application_tests TO identity_host_runtime;
GRANT SELECT (draft_id, status, expires_at) ON identity_application_operations TO identity_host_runtime, identity_worker_runtime;
GRANT SELECT, INSERT, UPDATE ON identity_registry_observations, identity_reader_proofs
    TO identity_host_runtime, identity_worker_runtime;
COMMIT;
