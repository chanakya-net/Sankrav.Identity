using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220130000_ApplicationReceipts")]
public sealed class ApplicationReceipts : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            CREATE TABLE public.identity_event_applications (
                product varchar(128) NOT NULL,
                position bigint NOT NULL CHECK (position>0),
                event_id uuid NOT NULL UNIQUE,
                receipt_id uuid NOT NULL,
                applied_at timestamptz NOT NULL,
                received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                PRIMARY KEY(product, position), UNIQUE(product,receipt_id)
            );
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("DROP TABLE public.identity_event_applications");
    }
}
