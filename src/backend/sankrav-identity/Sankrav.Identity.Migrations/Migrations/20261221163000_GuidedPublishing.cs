using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261221163000_GuidedPublishing")]
public sealed class GuidedPublishing : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        foreach (var schema in new[] { "application-setups", "publishing", "event-delivery" })
        {
            using var stream = typeof(GuidedPublishing).Assembly.GetManifestResourceStream(schema + ".sql")
                ?? throw new InvalidOperationException("Missing publication schema.");
            using var reader = new StreamReader(stream);
            migrationBuilder.Sql(reader.ReadToEnd());
        }
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Retain the publication history. Roll back the service instead.");
}
