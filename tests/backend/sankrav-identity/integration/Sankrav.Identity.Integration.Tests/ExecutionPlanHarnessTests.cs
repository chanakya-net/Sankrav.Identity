using System.Text.Json;
using Sankrav.Identity.Infrastructure.Delivery;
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
            var size = int.Parse(
                Environment.GetEnvironmentVariable("IDENTITY_PLAN_ACCOUNTS") ?? "5000",
                System.Globalization.CultureInfo.InvariantCulture);
            await seeder.SeedVolumeUsersAsync(size, CancellationToken.None);
            await seeder.SeedVolumeQueuesAsync(size, CancellationToken.None);
            await context.Database.ExecuteSqlRawAsync("ANALYZE;");
        }

        await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
        await conn.OpenAsync();

        // 1. Readiness query plan capture (migration presence check on __EFMigrationsHistory PK).
        var readinessSql = DatabaseReadinessProbe.MigrationPresentSql.Replace(
            "{0}",
            "'" + db.LatestMigrationId + "'",
            StringComparison.Ordinal);
        var readinessPlan = await ExplainAsync(conn, "readiness", readinessSql);
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(readinessPlan, GrowingTables));

        // 2. Indexed lookup on growing AspNetUsers table must NOT use Seq Scan.
        var userLookupPlan = await ExplainAsync(
            conn, "user",
            "SELECT \"Id\", security_revision FROM public.\"AspNetUsers\" WHERE \"NormalizedUserName\" = 'VOL-2500@SANKRAV.TEST'");
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(userLookupPlan, GrowingTables));

        var grants = await ExplainAsync(
            conn, "authorization", "SELECT \"Status\" FROM \"OpenIddictAuthorizations\" WHERE \"Id\"='vol-1234'");
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(grants, GrowingTables));
        AssertExecuted(grants, "Index Name", "PK_OpenIddictAuthorizations");
        await using var tx = await conn.BeginTransactionAsync();
        await using var sms = new NpgsqlCommand(
            "UPDATE identity_delivery_sink_messages SET channel='Sms' WHERE status='Pending'", conn);
        Assert.True(await sms.ExecuteNonQueryAsync() > 0);
        var claim = DeliveryOutboxProcessor.ClaimBatchSql
            .Replace("{0}", "now()", StringComparison.Ordinal)
            .Replace("{1}", "50", StringComparison.Ordinal);
        var claimPlan = await ExplainAsync(conn, "claim", claim);
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(claimPlan, GrowingTables));
        AssertExecuted(claimPlan, "Index Name", "ix_identity_delivery_sink_due");
        AssertExecuted(claimPlan, "Relation Name", "identity_feature_switches");
        var seeds = new[]
        {
            PlatformSeeder.SeedFeatureSwitchesSql, PlatformSeeder.SeedKeyReferencesSql,
            PlatformSeeder.SeedClientsSql, PlatformSeeder.SeedSyntheticAccountsSql,
        };
        for (var j = 0; j < seeds.Length; j++)
        {
            var sql = seeds[j].Replace("@now", "now()", StringComparison.Ordinal)
                .Replace("@signingKeyId", "'kid-local-2026-01'", StringComparison.Ordinal);
            var plan = await ExplainAsync(conn, $"seed-{j}", sql);
            Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(plan, GrowingTables));
        }

        await tx.RollbackAsync();

        // 3. Seeded violation check (PM4 / PM12): unindexed filter on growing AspNetUsers triggers Seq Scan detection.
        var badPlan = await ExplainAsync(
            conn, "negative",
            "SELECT \"Id\" FROM public.\"AspNetUsers\" WHERE display_name = 'Volume User 2500'");
        Assert.NotEmpty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(badPlan, GrowingTables));
    }

    private static void AssertExecuted(string json, string property, string name)
    {
        using var document = JsonDocument.Parse(json);
        var stack = new Stack<JsonElement>();
        stack.Push(document.RootElement[0].GetProperty("Plan"));
        while (stack.TryPop(out var node))
        {
            if (node.TryGetProperty(property, out var match) && match.GetString() == name)
            {
                Assert.True(node.GetProperty("Actual Loops").GetInt64() > 0, name);
                Assert.True(node.GetProperty("Actual Rows").GetInt64() > 0, name);
                return;
            }

            if (node.TryGetProperty("Plans", out var children))
            {
                foreach (var child in children.EnumerateArray())
                {
                    stack.Push(child);
                }
            }
        }

        Assert.Fail($"Missing {name} in captured plan.");
    }

    private static async Task<string> ExplainAsync(NpgsqlConnection conn, string name, string sql)
    {
        await using var cmd = new NpgsqlCommand($"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}", conn);
        var json = Convert.ToString(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
        Assert.False(string.IsNullOrWhiteSpace(json));
        var directory = Environment.GetEnvironmentVariable("IDENTITY_PLAN_DIR") ?? Path.Combine(AppContext.BaseDirectory, "plans");
        Directory.CreateDirectory(directory);
        await File.WriteAllTextAsync(Path.Combine(directory, name + ".json"), json);
        return json;
    }
}
