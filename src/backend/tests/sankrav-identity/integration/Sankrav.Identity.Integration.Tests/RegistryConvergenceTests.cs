using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RegistryConvergenceTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory();
    public void Dispose() => _folder.Delete(true);

    [Fact]
    public async Task HostAndWorkerProveOnlyTheirOwnSecretsAndObserveGenerationsIncludingMissedNotifications()
    {
        var hostPath = Path.Combine(_folder.FullName, "host.json");
        var workerPath = Path.Combine(_folder.FullName, "worker.json");
        var db = await fixture.CreateMigratedDatabaseAsync(true, hostPath, workerPath);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostPath, db.LatestMigrationId, new QueryCountInterceptor());
        await using var worker = new IdentityWorkerFactory(db.WorkerRuntimeConnectionString, workerPath, db.LatestMigrationId);
        using var h1 = host.WithWebHostBuilder(b => b.UseSetting("CONTAINER_APP_REPLICA_NAME", "host1"));
        using var h2 = host.WithWebHostBuilder(b => b.UseSetting("CONTAINER_APP_REPLICA_NAME", "host2"));
        using var w1 = worker.WithWebHostBuilder(b => b.UseSetting("CONTAINER_APP_REPLICA_NAME", "worker1"));
        using var w2 = worker.WithWebHostBuilder(b => b.UseSetting("CONTAINER_APP_REPLICA_NAME", "worker2"));
        var hostSecrets = h1.Services.GetRequiredService<ISecretStore>();
        var workerSecrets = w1.Services.GetRequiredService<ISecretStore>();
        _ = h2.Services;
        _ = w2.Services;
        await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
        await conn.OpenAsync();
        await ObserveAsync(conn, 0, false, 15);

        var versions = await CreateSutAsync(hostSecrets, workerSecrets);
        await using var statement = conn.CreateCommand();
        statement.CommandText = """
            WITH draft AS (
                INSERT INTO identity_registration_drafts(id,client_id,product,base_revision,candidate,proposer,reason,recorded_at)
                VALUES(gen_random_uuid(),'check-web','check',0,'{}',gen_random_uuid(),'test',now()) RETURNING id
            )
            INSERT INTO identity_bindings(candidate_id,client_id,workload,versions)
            SELECT id,'check-web','stub',@versions::jsonb FROM draft;
            UPDATE identity_registry_generation SET generation=1;
            SELECT pg_notify('identity_client_registry_changed','*')
            """;
        statement.Parameters.AddWithValue("versions", JsonSerializer.Serialize(versions));
        await statement.ExecuteNonQueryAsync();
        await ObserveAsync(conn, 1, false, 5);
        statement.Parameters.Clear();
        statement.CommandText = "SELECT count(*) FROM identity_reader_proofs";
        Assert.Equal(0L, await statement.ExecuteScalarAsync());
        statement.CommandText = """
            INSERT INTO identity_application_operations(
              id,draft_id,action,actor,actor_version,reason,intent_hash,requested_at,expires_at)
            SELECT gen_random_uuid(),candidate_id,'publish',gen_random_uuid(),gen_random_uuid(),'test','hash',now(),
              now()+interval '5 minutes'
            FROM identity_bindings;
            SELECT pg_notify('identity_client_registry_changed','*')
            """;
        await statement.ExecuteNonQueryAsync();
        await ObserveAsync(conn, 1, true, 5);
        statement.CommandText = "UPDATE identity_registry_generation SET generation=2";
        await statement.ExecuteNonQueryAsync();
        await ObserveAsync(conn, 2, true, 30);
    }

    private static async Task<Dictionary<string, string>> CreateSutAsync(ISecretStore host, ISecretStore worker)
    {
        var versions = new Dictionary<string, string>();
        foreach (var purpose in new[] { "code-redemption--check-web", "status-query--check", "product-signal--check",
            "product-invitation--check-web", "event-delivery--check" })
        {
            var store = purpose.StartsWith("event-delivery", StringComparison.Ordinal) ? worker : host;
            var name = "identity--" + purpose;
            var value = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            Assert.False((await store.SetSecretAsync(name, value, default)).IsError);
            versions[name] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
        }
        return versions;
    }

    private static async Task ObserveAsync(NpgsqlConnection conn, int generation, bool requireProof, int seconds)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT count(*)=4 AND count(DISTINCT o.kind)=2
            FROM identity_registry_observations o
            LEFT JOIN identity_reader_proofs p USING(kind,instance)
            WHERE generation=$1 AND (NOT $2 OR p.observed_at>now()-interval '30 seconds')
            """;
        cmd.Parameters.AddWithValue(generation);
        cmd.Parameters.AddWithValue(requireProof);
        var timer = Stopwatch.StartNew();
        while (timer.Elapsed.TotalSeconds < seconds)
        {
            if (await cmd.ExecuteScalarAsync() is true)
            {
                Console.WriteLine($"Observed generation {generation} on four services in {timer.ElapsedMilliseconds} ms.");
                return;
            }
            await Task.Delay(25);
        }
        Assert.Fail($"Generation {generation} did not converge within {seconds} seconds.");
    }
}
