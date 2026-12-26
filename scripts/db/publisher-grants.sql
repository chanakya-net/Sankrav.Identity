BEGIN;
GRANT SELECT, INSERT (product,slot) ON identity_signal_budget TO identity_publisher;
GRANT USAGE ON SCHEMA public, admin TO identity_publisher;
-- A harmless lock column enables SELECT FOR SHARE without granting changes to any actor authority.
ALTER TABLE admin.operator_account ADD COLUMN IF NOT EXISTS publication_lock boolean;
GRANT SELECT (id,version,product_scopes,grants,state), UPDATE (publication_lock) ON admin.operator_account TO identity_publisher;
GRANT SELECT, UPDATE (closed,updated_at) ON identity_application_setups TO identity_publisher;
GRANT SELECT, UPDATE (published_at,state,failure,generation,evidence_expires) ON identity_registration_drafts TO identity_publisher;
GRANT SELECT, UPDATE (status,lease_id,lease_until,attempts,retry_at,failure,checks,completed_at)
    ON identity_application_operations TO identity_publisher;
GRANT SELECT, INSERT, UPDATE ON identity_workload_directory, identity_products, identity_client_capabilities,
    identity_client_registrations, "OpenIddictApplications", identity_registration_verifications TO identity_publisher;
GRANT SELECT ("ApplicationId","Status"), UPDATE ("Status") ON "OpenIddictTokens" TO identity_publisher;
GRANT SELECT, UPDATE ON identity_registry_generation TO identity_publisher;
GRANT SELECT ON identity_registry_observations, identity_reader_proofs TO identity_publisher;
GRANT SELECT, INSERT, UPDATE, DELETE ON identity_bindings, identity_effective_credentials, identity_provisioning TO identity_publisher;
GRANT SELECT, INSERT ON identity_publication_stage, identity_registration_revisions,
    identity_registration_activations, identity_publication_history TO identity_publisher;
COMMIT;
GRANT SELECT (id,draft_id,created_at,finished_at,passed,failure) ON identity_application_tests TO identity_publisher;
GRANT SELECT ON admin.operator_proof TO identity_publisher;
GRANT SELECT (id,operator_id,version) ON admin.session TO identity_publisher;
GRANT SELECT, DELETE ON identity_delivery_observation,identity_registry_observations,identity_reader_proofs TO identity_publisher;
GRANT SELECT, UPDATE (seen_at,certificate_expiry,approved,decided_at,evidence,result_version,decision_hash)
    ON admin.server_request TO identity_publisher;
-- Independent reviews
GRANT UPDATE (checked_at,check_result,public_ips,private_ips) ON admin.server_request TO identity_publisher;
GRANT SELECT, UPDATE (completed_at,failure) ON admin.server_review TO identity_publisher;
GRANT SELECT (revoked,created,last_seen) ON admin.session TO identity_publisher;
-- Permit a share lock during reviewer revalidation, without write access to session authority.
ALTER TABLE admin.session ADD COLUMN IF NOT EXISTS review_lock boolean;
GRANT UPDATE (review_lock) ON admin.session TO identity_publisher;
