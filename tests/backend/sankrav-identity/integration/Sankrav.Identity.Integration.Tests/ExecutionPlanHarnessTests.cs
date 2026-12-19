using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Integration.Tests;

public static class ExecutionPlanAnalyzer
{
    public static IReadOnlyList<string> FindSeqScansOnGrowingTables(
        string explainJson,
        IReadOnlySet<string> growingTables)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(explainJson);
        ArgumentNullException.ThrowIfNull(growingTables);

        using var doc = JsonDocument.Parse(explainJson);
        var violations = new List<string>();
        foreach (var entry in doc.RootElement.EnumerateArray())
        {
            if (entry.TryGetProperty("Plan", out var plan))
            {
                WalkNode(plan, growingTables, violations);
            }
        }

        return violations;
    }

    private static void WalkNode(
        JsonElement node,
        IReadOnlySet<string> growingTables,
        List<string> violations)
    {
        var nodeType = node.TryGetProperty("Node Type", out var nt) ? nt.GetString() : null;
        var relation = node.TryGetProperty("Relation Name", out var rn) ? rn.GetString() : null;
        if (string.Equals(nodeType, "Seq Scan", StringComparison.Ordinal)
            && relation is not null
            && growingTables.Contains(relation))
        {
            violations.Add($"Seq Scan detected on growing table '{relation}'.");
        }

        if (node.TryGetProperty("Plans", out var children) && children.ValueKind == JsonValueKind.Array)
        {
            foreach (var child in children.EnumerateArray())
            {
                WalkNode(child, growingTables, violations);
            }
        }
    }
}

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ExecutionPlanHarnessTests(SharedPostgresFixture fixture)
{
    private static readonly HashSet<string> GrowingTables =
    [
        with(StringComparer.OrdinalIgnoreCase),
        "AspNetUsers",
        "OpenIddictTokens",
        "OpenIddictAuthorizations",
        "identity_delivery_sink_messages",
        "identity_feature_switch_audits",
    ];

    [Fact]
    public async Task BaselineQueries_UseIndexesOnVolumeSample_AndRejectSeqScansOnGrowingTables()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);

        var dbOptions = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(db.DeployerConnectionString, npgsql => npgsql.MigrationsAssembly("Sankrav.Identity.Migrations"))
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
            .Options;

        await using (var context = new IdentityDbContext(dbOptions))
        {
            var seeder = new PlatformSeeder(context, TimeProvider.System);
            await seeder.SeedVolumeUsersAsync(5_000, CancellationToken.None);
            await context.Database.ExecuteSqlRawAsync("ANALYZE;");
        }

        await using var conn = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await conn.OpenAsync();

        // 1. Readiness query plan capture (migration presence check on __EFMigrationsHistory PK).
        var readinessSql = DatabaseReadinessProbe.MigrationPresentSql.Replace(
            "{0}",
            "'20261218193547_PlatformTables'",
            StringComparison.Ordinal);
        var readinessPlan = await ExplainAsync(conn, readinessSql);
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(readinessPlan, GrowingTables));

        // 2. Indexed lookup on growing AspNetUsers table must NOT use Seq Scan.
        var userLookupPlan = await ExplainAsync(
            conn,
            "SELECT \"Id\", security_revision FROM public.\"AspNetUsers\" WHERE \"NormalizedUserName\" = 'VOL-2500@SANKRAV.TEST'");
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(userLookupPlan, GrowingTables));

        // 3. Seeded violation check (PM4 / PM12): unindexed filter on growing AspNetUsers triggers Seq Scan detection.
        var badPlan = await ExplainAsync(
            conn,
            "SELECT \"Id\" FROM public.\"AspNetUsers\" WHERE display_name = 'Volume User 2500'");
        Assert.NotEmpty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(badPlan, GrowingTables));
    }

    private static async Task<string> ExplainAsync(NpgsqlConnection conn, string sql)
    {
        await using var cmd = new NpgsqlCommand($"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}", conn);
        var json = Convert.ToString(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
        Assert.False(string.IsNullOrWhiteSpace(json));
        return json;
    }
}
