using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220120000_Casework")]
public sealed class Casework : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql(CreateSql);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
        ALTER TABLE public.identity_signal_receipts DROP COLUMN review_revision;
        DROP TABLE public.identity_case_operations, public.identity_case_authorizations, public.identity_case_notices,
            public.identity_case_access, public.identity_case_evidence,
            public.identity_case_decisions, public.identity_case_proposals,
            public.identity_case_assignments, public.identity_case_dependencies,
            public.identity_cases;
        """);
    }

    private const string CreateSql = """
        ALTER TABLE public.identity_signal_receipts ADD COLUMN review_revision bigint CHECK(review_revision>0);
        CREATE TABLE public.identity_cases (
            id uuid PRIMARY KEY,
            actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
            kind text NOT NULL CHECK (kind IN ('closure','lost_factor')),
            state text NOT NULL CHECK (state IN ('pending','review','blocked','approved','withdrawn','rejected','closed')),
            version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
            security_revision bigint NOT NULL,
            assigned_to uuid,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL
        );
        CREATE UNIQUE INDEX identity_cases_one_open
            ON public.identity_cases(actor,kind) WHERE state NOT IN ('withdrawn','rejected','closed');
        CREATE INDEX identity_cases_queue ON public.identity_cases(state,created_at,id);
        CREATE TABLE public.identity_case_operations (
            operation_id uuid PRIMARY KEY,
            operator_id uuid NOT NULL,
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            intent_hash bytea NOT NULL,
            result_version bigint NOT NULL,
            recorded timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE public.identity_case_dependencies (
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            product varchar(128) NOT NULL,
            status text NOT NULL CHECK (status IN ('Pending','Blocked','Ready')),
            product_revision bigint CHECK(product_revision>=0),
            PRIMARY KEY(case_id,product)
        );
        CREATE TABLE public.identity_case_assignments (
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            version bigint NOT NULL,
            operator_id uuid NOT NULL,
            assigned_to uuid NOT NULL,
            reason varchar(120) NOT NULL,
            recorded timestamptz NOT NULL,
            PRIMARY KEY(case_id,version)
        );
        CREATE TABLE public.identity_case_proposals (
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            version bigint NOT NULL,
            proposer uuid NOT NULL,
            proposer_version uuid NOT NULL,
            recommendation text NOT NULL CHECK (recommendation IN ('approve','reject')),
            recorded timestamptz NOT NULL,
            PRIMARY KEY(case_id,version),
            UNIQUE(case_id,version,proposer)
        );
        CREATE TABLE public.identity_case_decisions (
            case_id uuid NOT NULL,
            version bigint NOT NULL,
            proposer uuid NOT NULL,
            approver uuid NOT NULL CHECK (approver<>proposer),
            approver_version uuid NOT NULL,
            decision text NOT NULL CHECK (decision IN ('approve','reject')),
            recorded timestamptz NOT NULL,
            PRIMARY KEY(case_id,version),
            FOREIGN KEY(case_id,version,proposer) REFERENCES public.identity_case_proposals(case_id,version,proposer)
        );
        CREATE TABLE public.identity_case_evidence (
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            reference uuid NOT NULL,
            category text NOT NULL CHECK (category IN ('identity','retention','product')),
            recorded timestamptz NOT NULL,
            PRIMARY KEY(case_id,reference)
        );
        CREATE TABLE public.identity_case_access (
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            reference uuid NOT NULL,
            operator_id uuid NOT NULL,
            recorded timestamptz NOT NULL,
            FOREIGN KEY(case_id,reference) REFERENCES public.identity_case_evidence(case_id,reference)
        );
        CREATE TABLE public.identity_case_authorizations (
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            version bigint NOT NULL,
            evidence_ref uuid NOT NULL,
            authorized_at timestamptz NOT NULL,
            expires_at timestamptz NOT NULL CHECK(expires_at>authorized_at),
            PRIMARY KEY(case_id,version),
            FOREIGN KEY(case_id,evidence_ref) REFERENCES public.identity_case_evidence(case_id,reference)
        );
        CREATE TABLE public.identity_case_notices (
            case_id uuid NOT NULL REFERENCES public.identity_cases(id),
            version bigint NOT NULL,
            destination uuid NOT NULL,
            contact_revision bigint NOT NULL,
            purpose text NOT NULL,
            attempt_count integer NOT NULL DEFAULT 0,
            last_attempt timestamptz,
            evidence_at timestamptz,
            evidence_ref uuid,
            due_at timestamptz,
            lease_until timestamptz,
            PRIMARY KEY(case_id,version,destination,purpose),
            CHECK (evidence_at IS NULL OR (evidence_ref IS NOT NULL AND due_at IS NOT NULL
                AND due_at >= evidence_at + interval '24 hours'))
        );
        """;
}
