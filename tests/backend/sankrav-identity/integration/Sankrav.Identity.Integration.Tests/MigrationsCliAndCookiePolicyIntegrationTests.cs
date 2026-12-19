using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class MigrationsCliAndCookiePolicyIntegrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        $"sankrav-id-cli-int-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task MigrationsCli_GuardsDestructiveCommandsAndSeparatesHostWorkerSecrets()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        var hostSecretsPath = Path.Combine(_tempDir, "host-secrets.json");
        var workerSecretsPath = Path.Combine(_tempDir, "worker-secrets.json");

        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", db.DeployerConnectionString);
        Environment.SetEnvironmentVariable("IDENTITY_HOST_SECRETS_PATH", hostSecretsPath);
        Environment.SetEnvironmentVariable("IDENTITY_WORKER_SECRETS_PATH", workerSecretsPath);
        Environment.SetEnvironmentVariable("IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS", null);
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Local");
        try
        {
            Assert.Equal(0, await Migrations.Program.Main(["migrate"]));
            Assert.Equal(0, await Migrations.Program.Main(["verify-schema"]));
            Assert.Equal(0, await Migrations.Program.Main(["deploy"]));
            Assert.Equal(0, await Migrations.Program.Main(["apply-grants"]));

            // Unset environment fails CLOSED for seed/drop-recreate/seed-volume (allow-list guard).
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", null);
            Environment.SetEnvironmentVariable("DOTNET_ENVIRONMENT", null);
            Environment.SetEnvironmentVariable("IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS", "true");
            Assert.Equal(3, await Migrations.Program.Main(["seed"]));
            Assert.Equal(3, await Migrations.Program.Main(["drop-recreate"]));

            // Production environment also rejected even with opt-in flag.
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
            Assert.Equal(3, await Migrations.Program.Main(["drop-recreate"]));
            Assert.Equal(3, await Migrations.Program.Main(["seed"]));

            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Local");
            Environment.SetEnvironmentVariable("IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS", null);
            Assert.Equal(3, await Migrations.Program.Main(["drop-recreate"]));
            Environment.SetEnvironmentVariable("IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS", "true");
            Assert.Equal(0, await Migrations.Program.Main(["seed", "--bootstrap-local-secrets"]));
            Assert.Equal(0, await Migrations.Program.Main(["list-switches"]));

            // Switch mutations run under non-DDL host runtime role, validate lengths, and derive actor from DB role + exec ID.
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", db.HostRuntimeConnectionString);
            Environment.SetEnvironmentVariable("CONTAINER_APP_JOB_EXECUTION_NAME", "ops-exec-42");
            Assert.Equal(0, await Migrations.Program.Main(
                ["set-switch", "sms_delivery", "false", "--reason", "Spend guard"]));
            Assert.Equal(2, await Migrations.Program.Main(
                ["set-switch", "sms_delivery", "true", "--reason", new string('x', 500)]));
            Assert.Equal(2, await Migrations.Program.Main(["set-switch", "sms_delivery", "not-a-bool"]));
            Environment.SetEnvironmentVariable("CONTAINER_APP_JOB_EXECUTION_NAME", null);
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", db.DeployerConnectionString);

            Assert.Equal(1, await Migrations.Program.Main(["set-switch", "absent", "true", "--reason", "Unknown switch"]));
            Assert.Equal(2, await Migrations.Program.Main(["set-switch", "sms_delivery", "true"]));
            Assert.Equal(0, await Migrations.Program.Main(["seed-volume", "--accounts", "25"]));
            Assert.Equal(0, await Migrations.Program.Main(["drop-recreate", "--bootstrap-local-secrets"]));
            Assert.Equal(2, await Migrations.Program.Main(["unknown-cmd"]));
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", null);
            Environment.SetEnvironmentVariable("IDENTITY_HOST_SECRETS_PATH", null);
            Environment.SetEnvironmentVariable("IDENTITY_WORKER_SECRETS_PATH", null);
            Environment.SetEnvironmentVariable("IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS", null);
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", null);
        }

        Assert.True(File.Exists(hostSecretsPath));
        Assert.True(File.Exists(workerSecretsPath));

        // Worker secrets file must NEVER contain signing keys or Data Protection master keys.
        var workerJson = await File.ReadAllTextAsync(workerSecretsPath);
        Assert.DoesNotContain("signing-key", workerJson, StringComparison.Ordinal);
        Assert.DoesNotContain("dp-master-key", workerJson, StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE KEY", workerJson, StringComparison.Ordinal);
    }

    [Fact]
    public void DeploymentConnection_RequiresConfigurationOutsideDesignTimeAndAppliesTls()
    {
        const string direct = "IDENTITY_MIGRATIONS_CONNECTION";
        const string mode = "IdentityPlatform__DatabaseSslMode";
        const string secret = "IdentityPlatform__DatabaseConnectionSecretName";
        const string vault = "SecretStore__KeyVaultUri";
        var saved = new[] { direct, mode, secret, vault }.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var key in saved.Keys)
            {
                Environment.SetEnvironmentVariable(key, null);
            }

            Assert.Throws<InvalidOperationException>(() => Migrations.DatabaseOperations.ResolveConnectionString(false));
            Assert.Contains("design-time-only", Migrations.DatabaseOperations.ResolveConnectionString(true), StringComparison.Ordinal);
            Environment.SetEnvironmentVariable(secret, "test-db");
            Assert.Throws<InvalidOperationException>(() => Migrations.DatabaseOperations.ResolveConnectionString(false));
            Environment.SetEnvironmentVariable(direct, "Host=localhost;Database=test");
            Environment.SetEnvironmentVariable(mode, "VerifyFull");
            var connection = Migrations.DatabaseOperations.ResolveConnectionString(false);
            Assert.Equal(Npgsql.SslMode.VerifyFull, new Npgsql.NpgsqlConnectionStringBuilder(connection).SslMode);
        }
        finally
        {
            foreach (var (key, value) in saved)
            {
                Environment.SetEnvironmentVariable(key, value);
            }
        }
    }

    [Fact]
    public async Task HostCookiePolicy_EmitsRealHostOnlySecureSetCookieWithoutParentDomain()
    {
        var secretsPath = Path.Combine(_tempDir, "cookie-secrets.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);

        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            new QueryCountInterceptor());
        _ = factory.CreateClient();

        var cookieAuth = factory.Services
            .GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
            .Get(IdentityConstants.ApplicationScheme);
        var antiforgery = factory.Services.GetRequiredService<IOptions<AntiforgeryOptions>>().Value;

        Assert.Null(cookieAuth.Cookie.Domain);
        Assert.True(cookieAuth.Cookie.HttpOnly);
        Assert.Equal(CookieSecurePolicy.Always, cookieAuth.Cookie.SecurePolicy);
        Assert.Equal(Microsoft.AspNetCore.Http.SameSiteMode.Lax, cookieAuth.Cookie.SameSite);
        Assert.StartsWith("__Host-", cookieAuth.Cookie.Name, StringComparison.Ordinal);
        Assert.Null(antiforgery.Cookie.Domain);
        Assert.StartsWith("__Host-", antiforgery.Cookie.Name, StringComparison.Ordinal);

        // Append a deliberately parent-scoped cookie alongside a real login through the actual Host pipeline.
        await using var scoped = factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.AddControllers().AddApplicationPart(typeof(CookieProbeController).Assembly)));
        using var client = scoped.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://accounts.sankrav.test"),
            HandleCookies = false,
        });
        using var response = await client.GetAsync("/policy-probe");
        response.EnsureSuccessStatusCode();
        AssertCookieHeaders(response);
    }

    private static void AssertCookieHeaders(HttpResponseMessage response)
    {
        var headers = response.Headers.GetValues(HeaderNames.SetCookie).ToList();
        var probe = Assert.Single(headers, x => x.StartsWith("probe=ok", StringComparison.Ordinal));
        var login = Assert.Single(headers, x => x.StartsWith("__Host-sankrav-id=", StringComparison.Ordinal));
        foreach (var header in new[] { probe, login })
        {
            Assert.Contains("httponly", header, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("secure", header, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=lax", header, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("domain=", header, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Host_MissingConnectionSecret_ServesUnavailableUntilRecovery()
    {
        var path = Path.Combine(_tempDir, "connection.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: path);
        const string name = "identity--db-connection--host";
        await using var root = new IdentityHostFactory(string.Empty, path, db.LatestMigrationId, new QueryCountInterceptor());
        await using var factory = root.WithWebHostBuilder(builder =>
            builder.UseSetting("IdentityPlatform:DatabaseConnectionSecretName", name));
        using var client = factory.CreateClient();
        Assert.Equal(200, (int)(await client.GetAsync("/health/live")).StatusCode);
        Assert.Equal(503, (int)(await client.GetAsync("/health/ready")).StatusCode);
        var store = factory.Services.GetRequiredService<Application.Common.Interfaces.ISecretStore>();
        Assert.False((await store.SetSecretAsync(name, db.HostRuntimeConnectionString, default)).IsError);
        for (var attempt = 0; attempt < 30; attempt++)
        {
            if ((await client.GetAsync("/health/ready")).IsSuccessStatusCode)
            {
                return;
            }

            await Task.Delay(500);
        }

        Assert.Fail("Host did not recover after the DB secret was restored.");
    }

    [Fact]
    public async Task BootstrapRoles_SucceedsOnInitialRunAndPasswordRotationRerunAsNonSuperuserOnPostgres17()
    {
        // Mimics Azure PostgreSQL Flexible Server's non-superuser azure_pg_admin role on PG 16+.
        var dbName = $"az_bootstrap_{Guid.NewGuid():N}"[..26];
        var nonSuperAdmin = $"az_admin_{Guid.NewGuid():N}"[..20];
        const string nonSuperPw = "AzAdminBootPw!2026";

        await using (var superConn = new Npgsql.NpgsqlConnection(fixture.AdminConnectionString))
        {
            await superConn.OpenAsync();
            await using var createRoleCmd = new Npgsql.NpgsqlCommand(
                $"CREATE ROLE {nonSuperAdmin} LOGIN PASSWORD '{nonSuperPw}' NOSUPERUSER CREATEDB CREATEROLE;",
                superConn);
            await createRoleCmd.ExecuteNonQueryAsync();
            await using var createDbCmd = new Npgsql.NpgsqlCommand(
                $"CREATE DATABASE {dbName} OWNER {nonSuperAdmin};",
                superConn);
            await createDbCmd.ExecuteNonQueryAsync();
        }

        // In PostgreSQL 16+, CREATEROLE gives ADMIN TRUE, SET FALSE on created roles (like Azure azure_pg_admin).
        // Fresh PG 17 database keeps public owned by pg_database_owner (which resolves to database owner nonSuperAdmin).
        var dbSuperCs = new Npgsql.NpgsqlConnectionStringBuilder(fixture.AdminConnectionString)
        {
            Database = dbName,
        }.ConnectionString;
        await using (var dbSuper = new Npgsql.NpgsqlConnection(dbSuperCs))
        {
            await dbSuper.OpenAsync();
            const string grantRolesPrefix =
                "GRANT identity_deployer, identity_host_runtime, identity_worker_runtime, identity_readonly_ops TO ";
            await using var grantRoles = new Npgsql.NpgsqlCommand(
                $"{grantRolesPrefix}{nonSuperAdmin} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;",
                dbSuper);
            await grantRoles.ExecuteNonQueryAsync();
        }

        var nonSuperCs = new Npgsql.NpgsqlConnectionStringBuilder(fixture.AdminConnectionString)
        {
            Database = dbName,
            Username = nonSuperAdmin,
            Password = nonSuperPw,
        }.ConnectionString;

        try
        {
            // Run 1: initial bootstrap + schema ownership transfer + temporary password rotation.
            Assert.Equal(0, await RunBootstrapWithPasswordsAsync(
                nonSuperCs, "rotated-deployer-pw", "rotated-host-pw", "rotated-worker-pw", "rotated-ops-pw"));
            await AssertCanConnectAsync(dbName, "identity_deployer", "rotated-deployer-pw");
            await AssertNoLeftoverDeployerMembershipAsync(dbSuperCs, nonSuperAdmin);

            // Run 2: rerun (password rotation) when public is already owned by identity_deployer.
            Assert.Equal(0, await RunBootstrapWithPasswordsAsync(
                nonSuperCs, "test-deployer-pw", "test-host-pw", "test-worker-pw", "test-ops-pw"));
            await AssertCanConnectAsync(dbName, "identity_deployer", "test-deployer-pw");
            await AssertNoLeftoverDeployerMembershipAsync(dbSuperCs, nonSuperAdmin);

            // Run 3: rerun as superuser (local dev path) is also idempotent with zero warnings.
            Assert.Equal(0, await RunBootstrapWithPasswordsAsync(
                dbSuperCs, "test-deployer-pw", "test-host-pw", "test-worker-pw", "test-ops-pw"));
        }
        finally
        {
            await RunBootstrapWithPasswordsAsync(
                dbSuperCs, "test-deployer-pw", "test-host-pw", "test-worker-pw", "test-ops-pw");
        }

        await using var checkConn = new Npgsql.NpgsqlConnection(dbSuperCs);
        await checkConn.OpenAsync();
        await using var ownerCmd = new Npgsql.NpgsqlCommand(
            "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'",
            checkConn);
        var owner = Convert.ToString(
            await ownerCmd.ExecuteScalarAsync(),
            System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal("identity_deployer", owner);
    }

    private static async Task AssertNoLeftoverDeployerMembershipAsync(string dbSuperCs, string adminRole)
    {
        await using var conn = new Npgsql.NpgsqlConnection(dbSuperCs);
        await conn.OpenAsync();
        const string sql = """
            SELECT COUNT(*)
            FROM pg_auth_members m
            JOIN pg_roles gr ON gr.oid = m.roleid
            JOIN pg_roles mr ON mr.oid = m.member
            JOIN pg_roles gt ON gt.oid = m.grantor
            WHERE gr.rolname = 'identity_deployer'
              AND mr.rolname = @admin
              AND (m.set_option OR m.inherit_option OR gt.rolname = @admin)
            """;
        await using var cmd = new Npgsql.NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("admin", adminRole);
        var leftover = Convert.ToInt64(
            await cmd.ExecuteScalarAsync(),
            System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(0, leftover);
    }

    private static async Task<int> RunBootstrapWithPasswordsAsync(
        string connectionString,
        string deployerPw,
        string hostPw,
        string workerPw,
        string opsPw)
    {
        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", connectionString);
        Environment.SetEnvironmentVariable("IDENTITY_DEPLOYER_PASSWORD", deployerPw);
        Environment.SetEnvironmentVariable("IDENTITY_HOST_PASSWORD", hostPw);
        Environment.SetEnvironmentVariable("IDENTITY_WORKER_PASSWORD", workerPw);
        Environment.SetEnvironmentVariable("IDENTITY_OPS_PASSWORD", opsPw);
        try
        {
            return await Migrations.Program.Main(["bootstrap-roles"]);
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", null);
            Environment.SetEnvironmentVariable("IDENTITY_DEPLOYER_PASSWORD", null);
            Environment.SetEnvironmentVariable("IDENTITY_HOST_PASSWORD", null);
            Environment.SetEnvironmentVariable("IDENTITY_WORKER_PASSWORD", null);
            Environment.SetEnvironmentVariable("IDENTITY_OPS_PASSWORD", null);
        }
    }

    private async Task AssertCanConnectAsync(string dbName, string username, string password)
    {
        var cs = new Npgsql.NpgsqlConnectionStringBuilder(fixture.AdminConnectionString)
        {
            Database = dbName,
            Username = username,
            Password = password,
        }.ConnectionString;
        await using var conn = new Npgsql.NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new Npgsql.NpgsqlCommand("SELECT 1", conn);
        Assert.Equal(1, Convert.ToInt32(
            await cmd.ExecuteScalarAsync(),
            System.Globalization.CultureInfo.InvariantCulture));
    }
}

public sealed class CookieProbeController : ControllerBase
{
    [HttpGet("/policy-probe")]
    public async Task<IActionResult> IssueAsync()
    {
        Response.Cookies.Append("probe", "ok", new CookieOptions { Domain = ".sankrav.test" });
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "sub-cookie-test")],
            IdentityConstants.ApplicationScheme));
        await HttpContext.SignInAsync(IdentityConstants.ApplicationScheme, principal);
        return Ok();
    }
}
