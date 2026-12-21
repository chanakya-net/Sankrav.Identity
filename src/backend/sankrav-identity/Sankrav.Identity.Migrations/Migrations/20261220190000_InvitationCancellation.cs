using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220190000_InvitationCancellation")]
public sealed class InvitationCancellation : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            CREATE TABLE public.identity_invitation_cancellation (
                product text NOT NULL,
                client text NOT NULL,
                workspace text NOT NULL,
                offer uuid NOT NULL,
                version bigint NOT NULL CHECK (version > 0),
                expires timestamptz NOT NULL,
                PRIMARY KEY (product,client,workspace,offer,version)
            );
            CREATE INDEX invitation_cancellation_expiry ON public.identity_invitation_cancellation(expires);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Retain invitation cancellations during rollback.");
}
