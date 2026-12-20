using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220160000_MfaEnrollmentInvariant")]
public sealed class MfaEnrollmentInvariant : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        // The two rows are independently editable. Block write skew if both callers checked the old state.
        migrationBuilder.Sql("""
            CREATE UNIQUE INDEX ux_mandatory_mfa_requires_enrollment ON public.identity_feature_switches ((1))
            WHERE (name='mfa_customer_mandatory' AND enabled) OR (name='mfa_enrollment_available' AND NOT enabled);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("DROP INDEX public.ux_mandatory_mfa_requires_enrollment");
    }
}
