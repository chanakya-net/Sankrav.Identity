using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220110000_RegistrationOwnership")]
public sealed class RegistrationOwnership : Migration
{
    private const string Schema = """
            ALTER TABLE public.identity_client_registrations
                ADD COLUMN management_authority text NOT NULL DEFAULT 'seed'
                    CHECK (management_authority IN ('seed','managed')),
                ADD COLUMN admission_held boolean NOT NULL DEFAULT false,
                ADD COLUMN active_revision bigint NOT NULL DEFAULT 0 CHECK (active_revision >= 0);
            CREATE TABLE public.identity_session_lifetime_policy (
                generation bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                max_age_hours integer NOT NULL CHECK (max_age_hours BETWEEN 1 AND 2160),
                effective_at timestamptz NOT NULL,
                proposer uuid,
                proposer_version uuid,
                approver uuid CHECK (approver <> proposer),
                approver_version uuid,
                proposal_id uuid UNIQUE
            );
            INSERT INTO public.identity_session_lifetime_policy(max_age_hours,effective_at) VALUES (2160,'-infinity');
            CREATE INDEX ix_provider_unrevoked_created ON public.identity_provider_sessions(created_at_utc)
              WHERE revoked_at_utc IS NULL;
            CREATE INDEX ix_identity_session_lifetime_policy_time ON public.identity_session_lifetime_policy(effective_at);
            CREATE TABLE public.identity_session_policy_drafts (
                id uuid PRIMARY KEY,
                base_generation bigint NOT NULL REFERENCES public.identity_session_lifetime_policy(generation),
                max_age_hours integer NOT NULL CHECK (max_age_hours BETWEEN 1 AND 2160),
                proposer uuid NOT NULL,
                proposer_version uuid,
                reason text NOT NULL,
                recorded_at timestamptz NOT NULL,
                approver_version uuid,
                approval_operation uuid UNIQUE,
                approval_reason text
            );
            CREATE TABLE public.identity_registration_drafts (
                id uuid PRIMARY KEY,
                client_id text NOT NULL,
                product text NOT NULL,
                base_revision bigint NOT NULL CHECK (base_revision >= 0),
                candidate jsonb NOT NULL,
                proposer uuid NOT NULL,
                proposer_version uuid,
                reason text NOT NULL,
                recorded_at timestamptz NOT NULL,
                approver uuid CHECK (approver <> proposer),
                approver_version uuid,
                approval_operation uuid UNIQUE,
                approval_reason text,
                approved_at timestamptz,
                published_at timestamptz
            );
            CREATE TABLE public.identity_registration_verifications (
                draft_id uuid PRIMARY KEY REFERENCES public.identity_registration_drafts(id),
                candidate_digest text NOT NULL,
                attempt_id uuid NOT NULL DEFAULT gen_random_uuid(),
                verified_at timestamptz,
                verified_by text NOT NULL,
                evidence_ref text NOT NULL
            );
            CREATE TABLE public.identity_registration_revisions (
                client_id text NOT NULL REFERENCES public.identity_client_registrations(client_id),
                revision bigint NOT NULL CHECK (revision > 0),
                snapshot jsonb NOT NULL,
                recorded_by text NOT NULL,
                recorded_at timestamptz NOT NULL,
                PRIMARY KEY (client_id, revision)
            );
            CREATE TABLE public.identity_registration_activations (
                client_id text NOT NULL,
                revision bigint NOT NULL,
                activated_at timestamptz NOT NULL,
                activated_by text NOT NULL,
                evidence_ref text NOT NULL,
                PRIMARY KEY (client_id,revision),
                FOREIGN KEY (client_id,revision) REFERENCES public.identity_registration_revisions(client_id,revision)
            );
            """;

    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql(Schema);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        throw new NotSupportedException("Registry ownership must survive deployment rollback.");
    }
}
