using System.Text.Json;
using Npgsql;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PlatformInitializationTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task RepeatedInitializationPreservesOperatorSettingsAndNeverCreatesAProductOrCredential()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        var directory = Directory.CreateTempSubdirectory();
        var host = Path.Combine(directory.FullName, "host.json");
        var worker = Path.Combine(directory.FullName, "worker.json");
        var variables = new Dictionary<string, string>
        {
            ["IDENTITY_MIGRATIONS_CONNECTION"] = db.DeployerConnectionString,
            ["IDENTITY_HOST_SECRETS_PATH"] = host,
            ["IDENTITY_WORKER_SECRETS_PATH"] = worker,
            ["ASPNETCORE_ENVIRONMENT"] = "Testing",
        };
        var saved = variables.Keys.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var (name, value) in variables)
            {
                Environment.SetEnvironmentVariable(name, value);
            }

            await using var owner = NpgsqlDataSource.Create(db.DeployerConnectionString);
            Assert.Equal(0, await Migrations.Program.Main(["initialize-local", "--bootstrap-local-secrets"]));
            await CheckEmptyRegistryAsync(owner);
            var hostKeys = await ReadPlatformKeysAsync(host);
            var workerKeys = await ReadPlatformKeysAsync(worker);
            Assert.True(hostKeys["account-delivery-v1"] == workerKeys["account-delivery-v1"]);

            await using var changes = owner.CreateCommand("""
                INSERT INTO identity_delivery_setting(version,idle_fallback_minutes) VALUES (2,22);
                UPDATE identity_feature_switches SET enabled=false WHERE name='event_delivery';
                """);
            await changes.ExecuteNonQueryAsync();
            Assert.Equal(0, await Migrations.Program.Main(["deploy"]));
            Assert.Equal(0, await Migrations.Program.Main(["initialize-local", "--bootstrap-local-secrets"]));
            Assert.Equal(2, await Migrations.Program.Main(["seed-clients", "--env", "local"]));
            Assert.Equal(2, await Migrations.Program.Main(["seed-volume", "--accounts", "10"]));
            await CheckEmptyRegistryAsync(owner);
            Assert.True(hostKeys.SequenceEqual(await ReadPlatformKeysAsync(host)));
            Assert.True(workerKeys.SequenceEqual(await ReadPlatformKeysAsync(worker)));
            await using var read = owner.CreateCommand("""
                SELECT (SELECT idle_fallback_minutes FROM identity_delivery_setting ORDER BY version DESC LIMIT 1) = 22
                  AND NOT (SELECT enabled FROM identity_feature_switches WHERE name='event_delivery')
                """);
            Assert.True(await read.ExecuteScalarAsync() is true);
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
            Assert.Equal(3, await Migrations.Program.Main(["initialize-local", "--bootstrap-local-secrets"]));
        }
        finally
        {
            foreach (var (name, value) in saved)
            {
                Environment.SetEnvironmentVariable(name, value);
            }

            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task VerificationFailsWithAnUnappliedProviderMigration()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        const string connection = "IDENTITY_MIGRATIONS_CONNECTION";
        var previous = Environment.GetEnvironmentVariable(connection);
        try
        {
            Environment.SetEnvironmentVariable(connection, db.DeployerConnectionString);
            await using var owner = NpgsqlDataSource.Create(db.DeployerConnectionString);
            await using var sql = owner.CreateCommand("""DELETE FROM "__EFMigrationsHistory" WHERE "MigrationId"=$1""");
            sql.Parameters.AddWithValue(db.LatestMigrationId);
            Assert.Equal(1, await sql.ExecuteNonQueryAsync());
            Assert.Equal(1, await Migrations.Program.Main(["verify-schema"]));
        }
        finally
        {
            Environment.SetEnvironmentVariable(connection, previous);
        }
    }

    private static async Task CheckEmptyRegistryAsync(NpgsqlDataSource db)
    {
        await using var cmd = db.CreateCommand("""
            SELECT NOT EXISTS (SELECT FROM identity_client_registrations)
                AND NOT EXISTS (SELECT FROM "OpenIddictApplications")
                AND NOT EXISTS (SELECT FROM "AspNetUsers")
                AND NOT EXISTS (SELECT FROM identity_products)
                AND NOT EXISTS (SELECT FROM identity_bindings)
                AND NOT EXISTS (SELECT FROM identity_provisioning)
                AND NOT EXISTS (SELECT FROM identity_effective_credentials)
                AND NOT EXISTS (SELECT FROM identity_registration_drafts)
                AND NOT EXISTS (SELECT FROM identity_application_setups)
                AND NOT EXISTS (SELECT FROM identity_application_operations)
                AND NOT EXISTS (SELECT FROM identity_workload_directory)
                AND EXISTS (SELECT FROM identity_key_references)
                AND EXISTS (SELECT FROM identity_event_key_references)
            """);
        Assert.True(await cmd.ExecuteScalarAsync() is true);
    }

    private static async Task<SortedDictionary<string, string>> ReadPlatformKeysAsync(string path)
    {
        var keys = JsonSerializer.Deserialize<SortedDictionary<string, string>>(await File.ReadAllTextAsync(path))!;
        foreach (var prefix in new[] { "code-redemption", "status-query", "event-delivery", "product-invitation", "product-signal" })
        {
            Assert.DoesNotContain(keys.Keys, key => key.StartsWith("identity--" + prefix + "--", StringComparison.Ordinal));
        }
        return keys;
    }
}
