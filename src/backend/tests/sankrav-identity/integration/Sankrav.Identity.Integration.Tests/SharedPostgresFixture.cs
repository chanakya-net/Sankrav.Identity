using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;
using Sankrav.Identity.Migrations.Seed;
using Testcontainers.PostgreSql;

namespace Sankrav.Identity.Integration.Tests;

[CollectionDefinition(Name)]
public sealed class PostgresIntegrationGroup : ICollectionFixture<SharedPostgresFixture>
{
    public const string Name = "PostgresIntegration";
}

public sealed class SharedPostgresFixture : IAsyncLifetime
{
    private const string DeployerPw = "test-deployer-pw";
    private const string HostPw = "test-host-pw";
    private const string WorkerPw = "test-worker-pw";
    private const string OpsPw = "test-ops-pw";

    private readonly PostgreSqlContainer _container = new PostgreSqlBuilder("postgres:17-alpine")
        .WithDatabase("postgres")
        .WithUsername("postgres")
        .WithPassword("postgres-admin-pw")
        .Build();

    // Admin, operator, publisher and custody tests derive connection strings for unique databases from this base.
    // Avoid retaining an idle pool per database/role until pruning. Pool-specific tests opt in explicitly.
    public string AdminConnectionString =>
        new NpgsqlConnectionStringBuilder(_container.GetConnectionString()) { Pooling = false }.ConnectionString;
    public string RepoRoot { get; } = FindRepoRoot();

    public async ValueTask InitializeAsync()
    {
        await _container.StartAsync();
        await using var conn = new NpgsqlConnection(AdminConnectionString);
        await conn.OpenAsync();
        const string createRolesSql = """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_deployer') THEN
                    CREATE ROLE identity_deployer LOGIN PASSWORD 'test-deployer-pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_host_runtime') THEN
                    CREATE ROLE identity_host_runtime LOGIN PASSWORD 'test-host-pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_worker_runtime') THEN
                    CREATE ROLE identity_worker_runtime LOGIN PASSWORD 'test-worker-pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_readonly_ops') THEN
                    CREATE ROLE identity_readonly_ops LOGIN PASSWORD 'test-ops-pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                END IF;
            END
            $$;
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
            GRANT ALL ON SCHEMA public TO identity_deployer;
            """;
        await using var cmd = new NpgsqlCommand(createRolesSql, conn);
        await cmd.ExecuteNonQueryAsync();
    }

    public async ValueTask DisposeAsync() => await _container.DisposeAsync();

    public async Task<ProvisionedDatabase> CreateMigratedDatabaseAsync(
        bool seedFixtures = true,
        string? hostSecretsPath = null,
        string? workerSecretsPath = null)
    {
        var dbName = $"sankrav_id_{Guid.NewGuid():N}";
        await using (var admin = new NpgsqlConnection(AdminConnectionString))
        {
            await admin.OpenAsync();
            await using var createDb = new NpgsqlCommand(
                $"CREATE DATABASE \"{dbName}\" OWNER identity_deployer;",
                admin);
            await createDb.ExecuteNonQueryAsync();

            await using var grantConnect = new NpgsqlCommand(
                $"GRANT CONNECT ON DATABASE \"{dbName}\" TO identity_host_runtime, identity_worker_runtime, identity_readonly_ops;",
                admin);
            await grantConnect.ExecuteNonQueryAsync();
        }

        var deployerCs = BuildRoleConnectionString(dbName, "identity_deployer", DeployerPw);
        var hostCs = BuildRoleConnectionString(dbName, "identity_host_runtime", HostPw);
        var workerCs = BuildRoleConnectionString(dbName, "identity_worker_runtime", WorkerPw);
        var opsCs = BuildRoleConnectionString(dbName, "identity_readonly_ops", OpsPw);

        var dbOptions = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(deployerCs, npgsql => npgsql.MigrationsAssembly("Sankrav.Identity.Migrations"))
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
            .Options;

        string latestMigration;
        await using (var dbContext = new IdentityDbContext(dbOptions))
        {
            await dbContext.Database.MigrateAsync();
            var applied = await dbContext.Database.GetAppliedMigrationsAsync();
            latestMigration = applied.Last();

            var grantsSql = await File.ReadAllTextAsync(
                Path.Combine(RepoRoot, "scripts/db/post-migration-grants.sql"));
            await dbContext.Database.ExecuteSqlRawAsync(grantsSql);

            if (seedFixtures)
            {
                var seeder = new PlatformSeeder(dbContext, TimeProvider.System);
                await seeder.SeedFixturesAsync("kid-local-2026-01", CancellationToken.None);
            }
        }

        await BootstrapLocalSecretsAsync(dbOptions, seedFixtures, hostSecretsPath, workerSecretsPath);
        return new ProvisionedDatabase(dbName, deployerCs, hostCs, workerCs, opsCs, latestMigration);
    }

    private static async Task BootstrapLocalSecretsAsync(
        DbContextOptions<IdentityDbContext> dbOptions,
        bool seedFixtures,
        string? hostSecretsPath,
        string? workerSecretsPath)
    {
        if (!string.IsNullOrWhiteSpace(hostSecretsPath))
        {
            var hostOpts = new SecretStoreOptions
            {
                Provider = "LocalFile",
                LocalStorePath = hostSecretsPath,
                ActiveSigningKeyId = "kid-local-2026-01",
                ActiveEncryptionKeyId = "enc-local-2026-01",
                ActiveDataProtectionKeyId = "dp-local-2026-01",
            };
            var hostStore = new LocalFileSecretStore(Options.Create(hostOpts));
            await PlatformSeeder.BootstrapHostLocalSecretsAsync(hostStore, hostOpts, CancellationToken.None);
            if (seedFixtures)
            {
                await SeedCapabilitiesAsync(dbOptions, hostSecretsPath);
            }
        }

        if (!string.IsNullOrWhiteSpace(workerSecretsPath))
        {
            var workerOpts = new SecretStoreOptions
            {
                Provider = "LocalFile",
                LocalStorePath = workerSecretsPath,
            };
            var workerStore = new LocalFileSecretStore(Options.Create(workerOpts));
            var eventPublicJwk = await PlatformSeeder.BootstrapWorkerLocalSecretsAsync(
                workerStore,
                workerOpts.HealthProbeSecretName,
                CancellationToken.None);
            if (seedFixtures)
            {
                await using var dbContext = new IdentityDbContext(dbOptions);
                var seeder = new PlatformSeeder(dbContext, TimeProvider.System);
                await seeder.SeedEventKeyReferenceAsync("ekid-local-2026-01", eventPublicJwk, CancellationToken.None);
            }
        }
    }

    private static async Task SeedCapabilitiesAsync(DbContextOptions<IdentityDbContext> options, string path)
    {
        await using var db = new IdentityDbContext(options);
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO identity_workload_directory
            SELECT DISTINCT product, 'fixtures', 'local', ARRAY[]::text[], '', ARRAY[]::text[], ARRAY[]::text[],
                gen_random_uuid(), 'fixture', 'infinity'::timestamptz, product
            FROM (SELECT DISTINCT product FROM identity_client_registrations) AS fixtures;
            INSERT INTO identity_products
            SELECT product, product='retail', 1, 'fixtures', product, coalesce(max(event_endpoint_uri),'')
            FROM identity_client_registrations GROUP BY product;
            INSERT INTO identity_client_capabilities
            SELECT client_id, client_id IN ('stub-web','messages-sim-web-local','garage-web-local','retail-web-local'),
                client_id IN ('garage-web-local','retail-web-local'), client_id='retail-web-local', 1, ARRAY[]::text[], product
            FROM identity_client_registrations;
            """);
        var values = JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(path))!;
        foreach (var (name, value) in values)
        {
            if (name.StartsWith("identity--status-query--", StringComparison.Ordinal)
                || name.StartsWith("identity--product-invitation--", StringComparison.Ordinal)
                || name.StartsWith("identity--product-signal--", StringComparison.Ordinal))
            {
                var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
                await db.Database.ExecuteSqlAsync($"INSERT INTO identity_effective_credentials VALUES({name},{digest})");
            }
        }
    }

    private string BuildRoleConnectionString(string dbName, string username, string password)
    {
        var builder = new NpgsqlConnectionStringBuilder(AdminConnectionString)
        {
            Database = dbName,
            Username = username,
            Password = password,
        };
        return builder.ConnectionString;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Sankrav.Identity.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not locate Sankrav.Identity.slnx.");
    }
}

public sealed record ProvisionedDatabase(
    string DatabaseName,
    string DeployerConnectionString,
    string HostRuntimeConnectionString,
    string WorkerRuntimeConnectionString,
    string ReadOnlyOpsConnectionString,
    string LatestMigrationId);
