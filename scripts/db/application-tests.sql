-- A new application accepts only its built-in test until that test passes.
ALTER TABLE identity_client_registrations ADD COLUMN admission_testing boolean NOT NULL DEFAULT false;
CREATE TABLE identity_application_tests (
    id uuid PRIMARY KEY,
    draft_id uuid NOT NULL REFERENCES identity_registration_drafts(id),
    client_id text NOT NULL REFERENCES identity_client_registrations(client_id),
    product text NOT NULL,
    requested_by uuid NOT NULL,
    ticket bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    account_id uuid UNIQUE REFERENCES "AspNetUsers"("Id"),
    opened_at timestamptz,
    signed_in_at timestamptz,
    reported_at timestamptz,
    linked_at timestamptz,
    closed_at timestamptz,
    delivered_at timestamptz,
    finished_at timestamptz,
    passed boolean,
    failure text,
    CHECK ((finished_at IS NULL) = (passed IS NULL)),
    CHECK ((account_id IS NULL) = (opened_at IS NULL)),
    CHECK ((passed IS FALSE) = (failure IS NOT NULL))
);
CREATE INDEX ix_application_tests_draft ON identity_application_tests(draft_id,created_at DESC);
CREATE INDEX ix_application_tests_open ON identity_application_tests(created_at) WHERE finished_at IS NULL;
-- The separate final check no longer exists. Its applications continue from the step before it.
UPDATE identity_registration_drafts SET state='published' WHERE state='ready';
