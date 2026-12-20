using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220150000_FactorRecovery")]
public sealed class FactorRecovery : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            ALTER TABLE public.identity_cases DROP CONSTRAINT identity_cases_state_check;
            ALTER TABLE public.identity_cases ADD CONSTRAINT identity_cases_state_check CHECK (
                state IN ('pending','review','blocked','approved','withdrawn','rejected','closed','enrollment_required'));
            CREATE TABLE public.identity_mfa_recovery_requirements(
                actor uuid PRIMARY KEY REFERENCES public."AspNetUsers"("Id"),
                case_id uuid NOT NULL UNIQUE REFERENCES public.identity_cases(id),
                security_revision bigint NOT NULL CHECK(security_revision>0),
                activated_at timestamptz NOT NULL
            );
            INSERT INTO public.identity_feature_switches(name,enabled,description,updated_by,updated_at_utc)
            VALUES ('recovery_activation',false,'Guarded customer factor recovery activation','system:migration',now())
            ON CONFLICT(name) DO NOTHING;
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            DROP TABLE public.identity_mfa_recovery_requirements;
            ALTER TABLE public.identity_cases DROP CONSTRAINT identity_cases_state_check;
            ALTER TABLE public.identity_cases ADD CONSTRAINT identity_cases_state_check CHECK (
                state IN ('pending','review','blocked','approved','withdrawn','rejected','closed'));

            DELETE FROM public.identity_feature_switches WHERE name='recovery_activation';
            """);
    }
}
