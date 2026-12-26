using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Application.Events;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using static Sankrav.Identity.Integration.Tests.Stage6StatusAndSignalsIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class SignalBudgetTests(SharedPostgresFixture fixture)
{
    internal static async Task<ServiceAdmission> RegisterAsync(string connectionString)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO identity_effective_credentials(name,digest) VALUES('identity--product-signal--retail','test-signal-digest')
            ON CONFLICT(name) DO UPDATE SET digest=excluded.digest
            """;
        await cmd.ExecuteNonQueryAsync();
        return new ServiceAdmission { Digest = "test-signal-digest" };
    }

    [Fact]
    public async Task ConcurrentDenialsCannotOverdrawTheEvidenceAllocation()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var admission = await RegisterAsync(db.DeployerConnectionString);
        await using var owner = NpgsqlDataSource.Create(db.DeployerConnectionString);
        await using var command = owner.CreateCommand("UPDATE identity_signal_budget SET denial_limit=3 WHERE product='retail'");
        await command.ExecuteNonQueryAsync();
        await using var source = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        var service = new SignalStore(source, TimeProvider.System, admission);
        var requests = Enumerable.Range(0, 12).Select(i => service.ProcessAsync(
            "retail", new Signal($"test-{i}", Guid.NewGuid().ToString(), SignalTypes.LinkEstablished), default));
        var results = await Task.WhenAll(requests);
        Assert.Equal(3, results.Count(r => r.FirstError.Code == "Events.SignalNotLinked"));
        Assert.Equal(9, results.Count(r => r.FirstError.Code == "Events.SignalCapacity"));
        command.CommandText = """
            SELECT denials=3 AND denials=(SELECT count(*) FROM account_audit
                WHERE method='signal' AND outcome='denied:retail:LinkEstablished')
            FROM identity_signal_budget WHERE product='retail'
            """;
        Assert.Equal(true, await command.ExecuteScalarAsync());
    }

    [Fact]
    public async Task FencedCutoverRecountsLegacyWritesWithoutDoubleCharging()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var owner = new NpgsqlConnection(db.DeployerConnectionString);
        await owner.OpenAsync();
        await using var cmd = owner.CreateCommand();
        cmd.CommandText = """
            INSERT INTO account_audit(actor,method,outcome,recorded)
            VALUES(NULL,'signal','denied:retail:LinkEstablished',now())
            """;
        await cmd.ExecuteNonQueryAsync();
        cmd.CommandText = await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "scripts/db/reconcile-signal-budgets.sql"));
        await cmd.ExecuteNonQueryAsync();
        await cmd.ExecuteNonQueryAsync();
        cmd.CommandText = "SELECT denials FROM identity_signal_budget WHERE product='retail'";
        Assert.Equal(1L, await cmd.ExecuteScalarAsync());
        await using var ops = new NpgsqlConnection(db.ReadOnlyOpsConnectionString);
        await ops.OpenAsync();
        await using var check = ops.CreateCommand();
        check.CommandText = await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "scripts/ops/signal-capacity.sql"));
        Assert.NotNull(await check.ExecuteScalarAsync());
    }

    [Fact]
    public async Task BudgetLockDeadlineAndMissingProvisioningFailClosed()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var admission = await RegisterAsync(db.DeployerConnectionString);
        await using var source = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        var service = new SignalStore(source, TimeProvider.System, admission);
        var signal = new Signal("unknown", Guid.NewGuid().ToString(), SignalTypes.LinkEstablished);
        await using var owner = new NpgsqlConnection(db.DeployerConnectionString);
        await owner.OpenAsync();
        await using var cmd = owner.CreateCommand();
        await using (var tx = await owner.BeginTransactionAsync())
        {
            cmd.CommandText = "SELECT 1 FROM identity_signal_budget WHERE product='retail' FOR UPDATE";
            await cmd.ExecuteNonQueryAsync();
            var busy = await service.ProcessAsync("retail", signal, default);
            Assert.Equal("Events.ServiceUnavailable", busy.FirstError.Code);
            await tx.RollbackAsync();
        }

        cmd.CommandText = "SELECT denials FROM identity_signal_budget WHERE product='retail'";
        Assert.Equal(0L, await cmd.ExecuteScalarAsync());
        var refused = await service.ProcessAsync("retail", signal, default);
        Assert.Equal("Events.SignalNotLinked", refused.FirstError.Code);
        Assert.Equal(1L, await cmd.ExecuteScalarAsync());
        admission.Digest = "obsolete";
        Assert.True((await service.ProcessAsync("retail", signal, default)).IsError);
        Assert.Equal(1L, await cmd.ExecuteScalarAsync());
        admission.Digest = "test-signal-digest";
        cmd.CommandText = "DELETE FROM identity_signal_budget WHERE product='retail'";
        await cmd.ExecuteNonQueryAsync();
        var missing = await service.ProcessAsync("retail", signal, default);
        Assert.Equal("Events.ServiceUnavailable", missing.FirstError.Code);
    }

    [Fact]
    public async Task ReplicasShareBothRoutesAndPreserveReplayWhenStorageRunsOut()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(root.FullName, "host.json");
            var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: path);
            await using var one = new IdentityHostFactory(
                db.HostRuntimeConnectionString, path, db.LatestMigrationId, new QueryCountInterceptor());
            await using var two = new IdentityHostFactory(
                db.HostRuntimeConnectionString, path, db.LatestMigrationId, new QueryCountInterceptor());
            using var first = one.CreateClient();
            using var second = two.CreateClient();
            var credentials = one.Services.GetRequiredService<IServiceCredentialProvider>();
            var key = (await credentials.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "retail", default)).Value;
            var other = (await credentials.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "garage", default)).Value;
            var actor = Guid.Parse("20000000-0000-0000-0000-000000000001");
            await SeedSessionAndBindingAsync(
                db.DeployerConnectionString, new SessionSeed(actor, "budget", "retail-web-local", "retail", 1));
            await using var source = NpgsqlDataSource.Create(db.DeployerConnectionString);
            await using var cmd = source.CreateCommand("""
                UPDATE identity_signal_budget SET link_limit=1,denial_limit=1 WHERE product='retail'
                """);
            await cmd.ExecuteNonQueryAsync();
            var link = new Signal("first", actor.ToString(), SignalTypes.LinkEstablished);
            var body = JsonSerializer.Serialize(link, ContractJson.Default.Signal);
            const string route = "/api/v1/signals";
            using var accepted = await PostJsonAsync(first, route, body, key);
            Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
            using var replay = await PostJsonAsync(second, route, body, key);
            Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
            var next = JsonSerializer.Serialize(link with { Id = "second" }, ContractJson.Default.Signal);
            using var full = await PostJsonAsync(second, route, next, key);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, full.StatusCode);
            Assert.Equal(TimeSpan.FromMinutes(5), full.Headers.RetryAfter!.Delta);
            var bad = JsonSerializer.Serialize(link with { Id = "bad", Sub = Guid.NewGuid().ToString() }, ContractJson.Default.Signal);
            using var denied = await PostJsonAsync(first, route, bad, key);
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
            using var suspended = await PostJsonAsync(second, route, bad, key);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, suspended.StatusCode);
            cmd.CommandText = """
                UPDATE identity_signal_budget SET tokens=0,refilled=now()+interval '1 minute'
                WHERE product='retail' AND links=1 AND denials=1
                """;
            Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
            var review = new ProductReviewResponse("review", actor.ToString(), Guid.NewGuid().ToString(), "Ready", 1);
            using var limited = await PostJsonAsync(second, "/api/v2/review-responses",
                JsonSerializer.Serialize(review, ContractJson.Default.ProductReviewResponse), key);
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.Equal(TimeSpan.FromSeconds(1), limited.Headers.RetryAfter!.Delta);
            using var limitedAgain = await PostJsonAsync(first, route, body, key);
            Assert.Equal(HttpStatusCode.TooManyRequests, limitedAgain.StatusCode);
            using var independent = await PostJsonAsync(first, route, bad, other);
            Assert.Equal(HttpStatusCode.Forbidden, independent.StatusCode);
        }
        finally
        {
            root.Delete(true);
        }
    }
}
