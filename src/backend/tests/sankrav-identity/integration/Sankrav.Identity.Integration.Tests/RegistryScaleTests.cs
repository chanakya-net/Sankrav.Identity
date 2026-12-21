using System.Diagnostics;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Infrastructure.Oidc;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RegistryScaleTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task LargestKeyRemainsAvailableAfterTheSnapshotLimit()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        var builder = new NpgsqlConnectionStringBuilder(db.HostRuntimeConnectionString) { Pooling = true };
        await using var host = NpgsqlDataSource.Create(builder.ConnectionString);
        await using var deployer = NpgsqlDataSource.Create(db.DeployerConnectionString);
        var previous = 0;
        foreach (var count in new[] { 1, 10, 256, 257 })
        {
            await InsertClientsAsync(deployer, previous + 1, count);
            var id = $"test-{count:000}";
            using var registry = CreateSut(host);
            var rows = await registry.GetActiveClientsAsync(default);
            Assert.Equal(count, rows.Count);
            Assert.Equal(Math.Min(count, 256), registry.CachedCount);
            var registration = await registry.FindByClientIdAsync(id, default);
            Assert.NotNull(registration);
            var byApp = await registry.FindByApplicationIdAsync(registration.ApplicationId, default);
            Assert.Equal(id, byApp?.ClientId);
            await MeasureAsync(count, "admission", 1000, async () =>
                (await registry.FindForAdmissionAsync(id, default))?.Registration.ClientId == id);
            await MeasureAsync(count, "lookup", 1000, async () =>
                (await registry.FindByClientIdAsync(id, default))?.ClientId == id);
            await MeasureAsync(count, "rebuild", 50, async () =>
            {
                registry.Invalidate();
                return (await registry.FindByClientIdAsync(id, default))?.ClientId == id;
            });
            previous = count;
        }
    }

    private static ClientRegistryCache CreateSut(NpgsqlDataSource host) =>
        new(() => host, Options.Create(new OidcServerOptions { ClientCacheMaxEntries = 256 }), TimeProvider.System);

    private static async Task InsertClientsAsync(NpgsqlDataSource db, int first, int last)
    {
        await using var command = db.CreateCommand("""
            WITH apps AS (
                INSERT INTO "OpenIddictApplications" ("Id","ClientId","ClientType","ApplicationType")
                SELECT gen_random_uuid()::text,'test-'||lpad(n::text,3,'0'),'confidential','web'
                FROM generate_series($1,$2) n RETURNING "Id","ClientId"
            )
            INSERT INTO identity_client_registrations
              (application_id,client_id,product,platform,environment,client_type,display_name,redirect_uris,
               logout_uris,scopes,key_references,owner,disabled,updated_by,updated_at_utc)
            SELECT "Id","ClientId","ClientId",'web','local','confidential','Temporary workload',
                ARRAY['https://'||"ClientId"||'.fixture.test/complete'],ARRAY['https://'||"ClientId"||'.fixture.test/logout'],
                ARRAY['openid'],ARRAY["ClientId"],'fixture',false,'fixture',now()
            FROM apps
            """);
        command.Parameters.AddWithValue(first);
        command.Parameters.AddWithValue(last);
        Assert.Equal(last - first + 1, await command.ExecuteNonQueryAsync());
    }

    private static async Task MeasureAsync(int count, string operation, int samples, Func<Task<bool>> action)
    {
        Assert.True(await action());
        var times = new double[samples];
        var began = Stopwatch.GetTimestamp();
        for (var i = 0; i < times.Length; ++i)
        {
            var start = Stopwatch.GetTimestamp();
            var found = await action();
            times[i] = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
            Assert.True(found);
        }
        var throughput = samples / Stopwatch.GetElapsedTime(began).TotalSeconds;
        Array.Sort(times);
        Console.WriteLine($"registry {count} {operation} samples={samples} ops/s={throughput:F0} " +
            $"us p50={times[samples / 2]:F3} p95={times[samples * 95 / 100]:F3} p99={times[samples * 99 / 100]:F3}");
    }
}
