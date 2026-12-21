DROP INDEX ux_identity_client_registrations_product_platform_env;
CREATE INDEX ix_identity_client_registrations_product_platform_env ON identity_client_registrations(product,platform,environment);
CREATE TABLE identity_registry_generation (
    singleton boolean PRIMARY KEY CHECK(singleton),
    generation bigint NOT NULL CHECK(generation >= 0)
);
INSERT INTO identity_registry_generation VALUES(true,0);
CREATE TABLE identity_registry_observations (
    kind text NOT NULL CHECK(kind IN ('host','worker')),
    instance text NOT NULL,
    generation bigint NOT NULL,
    observed_at timestamptz NOT NULL,
    PRIMARY KEY(kind,instance)
);
CREATE TABLE identity_workload_directory (
    workload text PRIMARY KEY,
    owner text NOT NULL,
    environment text NOT NULL,
    public_origins text[] NOT NULL,
    receiver_origin text NOT NULL,
    approved_addresses text[] NOT NULL,
    public_addresses text[] NOT NULL,
    version uuid UNIQUE NOT NULL,
    evidence text NOT NULL,
    expires_at timestamptz NOT NULL,
    certificate text NOT NULL UNIQUE
);
CREATE TABLE identity_products (
    product text PRIMARY KEY,
    event_confirmation boolean NOT NULL,
    generation bigint NOT NULL,
    owner text NOT NULL,
    workload text NOT NULL UNIQUE REFERENCES identity_workload_directory(workload),
    event_endpoint text NOT NULL
);
CREATE TABLE identity_client_capabilities (
    client_id text PRIMARY KEY REFERENCES identity_client_registrations(client_id),
    invitations boolean NOT NULL, bound_enrollment boolean NOT NULL, sign_in_after_setup boolean NOT NULL,
    generation bigint NOT NULL, approved_addresses text[] NOT NULL, workload text NOT NULL
);
CREATE TABLE identity_effective_credentials (
    name text PRIMARY KEY, digest text NOT NULL UNIQUE
);
CREATE TABLE identity_bindings (
    candidate_id uuid PRIMARY KEY REFERENCES identity_registration_drafts(id),
    client_id text NOT NULL,
    workload text NOT NULL REFERENCES identity_workload_directory(workload),
    generation bigint NOT NULL DEFAULT 0,
    active boolean NOT NULL DEFAULT false,
    versions jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    reads text[] NOT NULL DEFAULT ARRAY[]::text[],
    acknowledged_at timestamptz,
    smoke boolean
);
CREATE UNIQUE INDEX ix_binding_active ON identity_bindings(client_id) WHERE active;
CREATE INDEX ix_binding_workload ON identity_bindings(workload);
CREATE TABLE identity_reader_proofs (
    candidate_id uuid REFERENCES identity_bindings(candidate_id) ON DELETE CASCADE,
    kind text NOT NULL CHECK(kind IN ('host','worker')),
    instance text NOT NULL,
    observed_at timestamptz NOT NULL,
    PRIMARY KEY(candidate_id,kind,instance)
);
ALTER TABLE identity_registry_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_reader_proofs ENABLE ROW LEVEL SECURITY;
CREATE POLICY observations ON identity_registry_observations FOR SELECT USING (true);
CREATE POLICY readers ON identity_reader_proofs FOR SELECT USING (true);
CREATE POLICY observation_writes ON identity_registry_observations
    USING (current_user='identity_' || kind || '_runtime') WITH CHECK (current_user='identity_' || kind || '_runtime');
CREATE POLICY reader_writes ON identity_reader_proofs
    USING (current_user='identity_' || kind || '_runtime') WITH CHECK (current_user='identity_' || kind || '_runtime');
CREATE TABLE identity_publication_stage (
    draft_id uuid PRIMARY KEY REFERENCES identity_registration_drafts(id),
    digest text NOT NULL, versions jsonb NOT NULL, staged_at timestamptz NOT NULL
);
CREATE TABLE identity_publication_history (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), draft_id uuid, operation uuid,
    outcome text NOT NULL, detail text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE identity_provisioning (
    name text PRIMARY KEY, workload text NOT NULL, digest text UNIQUE, recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE identity_rehearsal (
    operation uuid PRIMARY KEY REFERENCES identity_application_operations(id),
    digest text NOT NULL, versions jsonb NOT NULL, issuer text NOT NULL, evidence text NOT NULL,
    results jsonb NOT NULL, recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE POLICY retire_observations ON identity_registry_observations FOR DELETE USING (current_user='identity_publisher');
CREATE POLICY retire_proofs ON identity_reader_proofs FOR DELETE USING (current_user='identity_publisher');
