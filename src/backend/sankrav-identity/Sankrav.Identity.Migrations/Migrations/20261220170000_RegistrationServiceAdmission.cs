using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220170000_RegistrationServiceAdmission")]
public sealed class RegistrationServiceAdmission : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            ALTER TABLE public.identity_client_registrations
                ADD COLUMN service_retained_during_publication boolean NOT NULL DEFAULT false
                CHECK (NOT service_retained_during_publication OR
                    (disabled AND management_authority='managed' AND active_revision>1));
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            ALTER TABLE public.identity_client_registrations DROP COLUMN service_retained_during_publication;
            """);
    }
}
