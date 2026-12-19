using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OidcKeyFallbackAndVerificationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private string SecretsPath() => Path.Combine(_tempDir, $"host-secrets-{Guid.NewGuid():N}.json");

    [Fact]
    public async Task DenyKeyDuringVaultOutage_ImmediatelyRemovesDeniedKeyAndSwitchesToLoadedReplacement()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-02");
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = factory.CreateClient();

        var secretStore = factory.Services.GetRequiredService<ISecretStore>();
        var secOpts = factory.Services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>();
        var oidcOpts = factory.Services.GetRequiredService<IOptions<OidcServerOptions>>();
        var keyMgr = factory.Services.GetRequiredService<SigningKeyManager>();
        Assert.False((await keyMgr.RegisterNextKeyAsync("kid-local-2026-02", default, "ops")).IsError);

        var failAllVault = false;
        var toggleStore = new ToggleFailureSecretStore(
            secretStore, _ => failAllVault, Errors.Platform.SecretStoreUnavailable);
        using var outageCreds = CreateCredentials(
            factory.Services.GetRequiredService<NpgsqlDataSource>(), toggleStore, secOpts, oidcOpts);
        await outageCreds.LoadAsync(default);
        Assert.Equal("kid-local-2026-01", outageCreds.ActiveSigningKeyId);

        // Scenario A: Vault goes unreachable, then operator runs deny-key 01 --replacement 02.
        failAllVault = true;
        await RunWithMigrationsEnvAsync(db.DeployerConnectionString, async () =>
        {
            Assert.Equal(0, await Migrations.Program.Main(
                ["deny-key", "kid-local-2026-01", "--replacement", "kid-local-2026-02"]));
            await outageCreds.LoadAsync(default);
            Assert.True(outageCreds.TryGetJwksBytes(out var afterOutageDeny));
            var afterOutageJwks = Encoding.UTF8.GetString(afterOutageDeny.Span);
            Assert.DoesNotContain("kid-local-2026-01", afterOutageJwks, StringComparison.Ordinal);
            Assert.Contains("kid-local-2026-02", afterOutageJwks, StringComparison.Ordinal);
            Assert.Equal("kid-local-2026-02", outageCreds.ActiveSigningKeyId);

            // Denying active 02 during vault outage with NO replacement must immediately withdraw JWKS.
            Assert.Equal(0, await Migrations.Program.Main(["deny-key", "kid-local-2026-02"]));
            await outageCreds.LoadAsync(default);
            Assert.False(outageCreds.TryGetJwksBytes(out _));
        });
    }

    [Fact]
    public async Task BadPromotionAndNonActiveOutage_StayReady_ScrubDeniedKeys_AndEnforceVerificationGate()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-02");
        // Positive verification-gate check:
        // 1) Before any Host replica loads readable key 02, promote-key refuses it without --force.
        await RunWithMigrationsEnvAsync(db.DeployerConnectionString, async () =>
        {
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-local-2026-02"]));
            Environment.SetEnvironmentVariable("OidcServer__KeyOverlapHours", "0");
            Assert.Equal(1, await Migrations.Program.Main(["promote-key", "kid-local-2026-02"]));
        });

        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = factory.CreateClient();

        var secretStore = factory.Services.GetRequiredService<ISecretStore>();
        var secOpts = factory.Services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>();
        var oidcOpts = factory.Services.GetRequiredService<IOptions<OidcServerOptions>>();
        var creds = factory.Services.GetRequiredService<ServerCredentials>();
        var probe = factory.Services.GetRequiredService<KeyMaterialHealthProbe>();

        await RunWithMigrationsEnvAsync(db.DeployerConnectionString, async () =>
        {
            // 2) Host replica loaded key 02 and stamped verified_at_utc -> promote-key succeeds WITHOUT --force.
            Environment.SetEnvironmentVariable("OidcServer__KeyOverlapHours", "0");
            await creds.LoadAsync(default);
            Assert.Equal(0, await Migrations.Program.Main(["promote-key", "kid-local-2026-02"]));
            await creds.LoadAsync(default);
            Assert.Equal("kid-local-2026-02", creds.ActiveSigningKeyId);

            // Low #1: Transient vault outage on Previous key keeps 2-key JWKS AND keeps replica ready.
            var flakyStore = new ToggleFailureSecretStore(
                secretStore,
                name => name == "identity--signing-key--kid-local-2026-01",
                Errors.Platform.SecretStoreUnavailable);
            var flakyMgr = new SigningKeyManager(
                () => factory.Services.GetRequiredService<NpgsqlDataSource>(),
                new SecretStoreKeyMaterialProvider(flakyStore),
                secOpts,
                oidcOpts,
                TimeProvider.System);
            var outageOutcome = await flakyMgr.LoadPublishedMaterialAsync(default, "kid-local-2026-02");
            Assert.True(outageOutcome.CanKeepVerifiedFallback);
            Assert.True(outageOutcome.KeepReady);

            // Medium #2 + High #1 Scenario B: Unverified key refused without --force;
            // if forced, replica keeps 02 active & ready (no LB drain) and denying older 01 STILL scrubs 01!
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-unreadable-promoted"]));
            Assert.Equal(1, await Migrations.Program.Main(["promote-key", "kid-unreadable-promoted"]));
            Assert.Equal(1, await Migrations.Program.Main(
                ["deny-key", "kid-local-2026-02", "--replacement", "kid-unreadable-promoted"]));
            Assert.Equal(0, await Migrations.Program.Main(["promote-key", "kid-unreadable-promoted", "--force"]));

            await creds.LoadAsync(default);
            Assert.Equal("kid-local-2026-02", creds.ActiveSigningKeyId);
            Assert.True(probe.IsHealthy);
            Assert.True(creds.NeedsFastRetry);

            Assert.Equal(0, await Migrations.Program.Main(["deny-key", "kid-local-2026-01"]));
            await creds.LoadAsync(default);
            Assert.True(creds.TryGetJwksBytes(out var scrubbed));
            var scrubbedJwks = Encoding.UTF8.GetString(scrubbed.Span);
            Assert.DoesNotContain("kid-local-2026-01", scrubbedJwks, StringComparison.Ordinal);
            Assert.Contains("kid-local-2026-02", scrubbedJwks, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task RunbookRecoveryFromBadPromotion_WorksWithoutForce_AndPublishesNextKeyInJwks()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        var client = factory.CreateClient();
        var creds = factory.Services.GetRequiredService<ServerCredentials>();
        var probe = factory.Services.GetRequiredService<KeyMaterialHealthProbe>();

        await RunWithMigrationsEnvAsync(db.DeployerConnectionString, async () =>
        {
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-bad-forced"]));
            Assert.Equal(0, await Migrations.Program.Main(["promote-key", "kid-bad-forced", "--force"]));
            await creds.LoadAsync(default);
            Assert.Equal("kid-local-2026-01", creds.ActiveSigningKeyId);
            Assert.True(probe.IsHealthy);

            // Follow runbook: provision good Next key and register it. Host verifies AND publishes it in JWKS.
            await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-03");
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-local-2026-03"]));
            await creds.LoadAsync(default);
            Assert.True(await IsKeyVerifiedAsync(db.DeployerConnectionString, "kid-local-2026-03"));
            Assert.Equal("kid-local-2026-01", creds.ActiveSigningKeyId);

            using var jwksRes = await client.GetAsync("/.well-known/jwks");
            var jwksBody = await jwksRes.Content.ReadAsStringAsync();
            Assert.Equal(System.Net.HttpStatusCode.OK, jwksRes.StatusCode);
            Assert.Contains("kid-local-2026-01", jwksBody, StringComparison.Ordinal);
            Assert.Contains("kid-local-2026-03", jwksBody, StringComparison.Ordinal);

            // Runbook step 4: deny bad key with verified replacement WITHOUT --force.
            Assert.Equal(0, await Migrations.Program.Main(
                ["deny-key", "kid-bad-forced", "--replacement", "kid-local-2026-03"]));
            await creds.LoadAsync(default);
            Assert.Equal("kid-local-2026-03", creds.ActiveSigningKeyId);
            Assert.True(probe.IsHealthy);
            Assert.False(creds.NeedsFastRetry);
            Assert.True(await HasAuditOutcomePrefixAsync(
                db.DeployerConnectionString, "promote_replacement:kid-local-2026-03:"));
        });
    }

    [Fact]
    public async Task RunbookRecoveryAfterCurrentDeniedWithoutReplacement_WorksWithoutForce_AndAuditsForceDeny()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        var client = factory.CreateClient();
        var creds = factory.Services.GetRequiredService<ServerCredentials>();
        var probe = factory.Services.GetRequiredService<KeyMaterialHealthProbe>();

        await RunWithMigrationsEnvAsync(db.DeployerConnectionString, async () =>
        {
            Assert.Equal(0, await Migrations.Program.Main(["deny-key", "kid-local-2026-01"]));
            await creds.LoadAsync(default);
            Assert.False(creds.TryGetJwksBytes(out _));
            Assert.False(probe.IsHealthy);

            await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-02");
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-local-2026-02"]));
            await creds.LoadAsync(default);
            Assert.True(await IsKeyVerifiedAsync(db.DeployerConnectionString, "kid-local-2026-02"));

            // With default 24h overlap and NO Current key, promote-key succeeds WITHOUT --force once verified.
            Assert.Equal(0, await Migrations.Program.Main(["promote-key", "kid-local-2026-02"]));
            await creds.LoadAsync(default);
            Assert.Equal("kid-local-2026-02", creds.ActiveSigningKeyId);
            Assert.True(probe.IsHealthy);
            using var jwksRes = await client.GetAsync("/.well-known/jwks");
            Assert.Equal(System.Net.HttpStatusCode.OK, jwksRes.StatusCode);

            // Forced replacement denial must audit as promote_replacement_force.
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-force-rep"]));
            Assert.Equal(0, await Migrations.Program.Main(
                ["deny-key", "kid-local-2026-02", "--replacement", "kid-force-rep", "--force"]));
            Assert.True(await HasAuditOutcomePrefixAsync(
                db.DeployerConnectionString, "promote_replacement_force:kid-force-rep:"));
        });
    }

    [Fact]
    public async Task TotalSigningLossLogsCritical_AndFreshReplicaServesPartialJwksOnNonActiveOutage()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-02");
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = factory.CreateClient();

        var ds = factory.Services.GetRequiredService<NpgsqlDataSource>();
        var secretStore = factory.Services.GetRequiredService<ISecretStore>();
        var secOpts = factory.Services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>();
        var oidcOpts = factory.Services.GetRequiredService<IOptions<OidcServerOptions>>();

        await RunWithMigrationsEnvAsync(db.DeployerConnectionString, async () =>
        {
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-local-2026-02"]));

            // 1) Fresh replica starting when only Next key has transient vault outage serves partial JWKS & stays ready.
            var logs = new CapturingLogger<SigningKeyManager>();
            var partialProbe = new KeyMaterialHealthProbe();
            var nextOutageStore = new ToggleFailureSecretStore(
                secretStore,
                name => name == "identity--signing-key--kid-local-2026-02",
                Errors.Platform.SecretStoreUnavailable);
            using var freshCreds = CreateCredentials(ds, nextOutageStore, secOpts, oidcOpts, partialProbe, logs);
            await freshCreds.LoadAsync(default);
            Assert.Equal("kid-local-2026-01", freshCreds.ActiveSigningKeyId);
            Assert.True(freshCreds.TryGetJwksBytes(out var partialJwks));
            Assert.Contains("kid-local-2026-01", Encoding.UTF8.GetString(partialJwks.Span), StringComparison.Ordinal);
            Assert.True(partialProbe.IsHealthy);
            Assert.True(freshCreds.NeedsFastRetry);
            Assert.Contains(logs.Entries, e => e.Message.Contains("serving partial JWKS set", StringComparison.Ordinal));
            Assert.DoesNotContain(logs.Entries, e => e.Message.Contains("retaining verified JWKS set", StringComparison.Ordinal));

            // 2) Total loss: access denied to Current key with no fallback logs Critical.
            var deniedLogs = new CapturingLogger<SigningKeyManager>();
            var deniedProbe = new KeyMaterialHealthProbe();
            var accessDeniedStore = new ToggleFailureSecretStore(
                secretStore,
                name => name == "identity--signing-key--kid-local-2026-01",
                Errors.KeyCustody.VaultAccessDenied);
            using var deniedCreds = CreateCredentials(ds, accessDeniedStore, secOpts, oidcOpts, deniedProbe, deniedLogs);
            await deniedCreds.LoadAsync(default);
            Assert.False(deniedCreds.TryGetJwksBytes(out _));
            Assert.False(deniedProbe.IsHealthy);
            Assert.Contains(deniedLogs.Entries, e =>
                e.Level == LogLevel.Critical && e.Message.Contains("Signing key unavailable:", StringComparison.Ordinal));

            // 3) Total loss: vault outage on Current key logs Critical.
            var outageLogs = new CapturingLogger<SigningKeyManager>();
            var outageStore = new ToggleFailureSecretStore(
                secretStore,
                name => name == "identity--signing-key--kid-local-2026-01",
                Errors.Platform.SecretStoreUnavailable);
            using var activeOutageCreds = CreateCredentials(ds, outageStore, secOpts, oidcOpts, null, outageLogs);
            await activeOutageCreds.LoadAsync(default);
            Assert.Contains(outageLogs.Entries, e =>
                e.Level == LogLevel.Critical && e.Message.Contains("Signing key unavailable:", StringComparison.Ordinal));

            // 4) Total loss: Current denied without replacement logs Critical.
            Assert.Equal(0, await Migrations.Program.Main(["deny-key", "kid-local-2026-01"]));
            var noActiveLogs = new CapturingLogger<SigningKeyManager>();
            using var noActiveCreds = CreateCredentials(ds, secretStore, secOpts, oidcOpts, null, noActiveLogs);
            await noActiveCreds.LoadAsync(default);
            Assert.False(noActiveCreds.TryGetJwksBytes(out _));
            Assert.Contains(noActiveLogs.Entries, e =>
                e.Level == LogLevel.Critical && e.Message.Contains("Signing key unavailable:", StringComparison.Ordinal));
        });
    }

    [Fact]
    public async Task ListenerReconnectAfterDroppedConnection_CatchesUpMissedKeyDenial()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-02");
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        var client = factory.CreateClient();
        var creds = factory.Services.GetRequiredService<ServerCredentials>();
        var dbName = new NpgsqlConnectionStringBuilder(db.HostRuntimeConnectionString).Database!;

        await RunWithMigrationsEnvAsync(db.DeployerConnectionString, async () =>
        {
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-local-2026-02"]));
            await WaitUntilAsync(async () => await IsKeyVerifiedAsync(db.DeployerConnectionString, "kid-local-2026-02"));

            // Wait until the background LISTEN connection is active, then terminate it from PostgreSQL.
            await WaitUntilAsync(async () => await TerminateListenBackendAsync(fixture.AdminConnectionString, dbName) > 0);

            // Deny key 01 while the listener is disconnected (so the pg_notify is missed).
            Assert.Equal(0, await Migrations.Program.Main(
                ["deny-key", "kid-local-2026-01", "--replacement", "kid-local-2026-02"]));

            // Reconnecting listener must catch up without waiting for the 5-minute periodic refresh.
            await WaitUntilAsync(
                () => Task.FromResult(string.Equals(creds.ActiveSigningKeyId, "kid-local-2026-02", StringComparison.Ordinal)),
                timeoutSeconds: 15);
            using var jwksResp = await client.GetAsync("/.well-known/jwks");
            var jwks = await jwksResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("kid-local-2026-01", jwks, StringComparison.Ordinal);
            Assert.Contains("kid-local-2026-02", jwks, StringComparison.Ordinal);
        });
    }

    private static async Task<int> TerminateListenBackendAsync(string adminCs, string dbName)
    {
        await using var conn = new NpgsqlConnection(adminCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            """
            SELECT count(*)::int FROM (
              SELECT pg_terminate_backend(pid)
              FROM pg_stat_activity
              WHERE datname = @db
                AND pid <> pg_backend_pid()
                AND query LIKE 'LISTEN identity_%'
            ) t;
            """,
            conn);
        cmd.Parameters.AddWithValue("db", dbName);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> predicate, int timeoutSeconds = 10)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(timeoutSeconds);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (await predicate())
            {
                return;
            }

            await Task.Delay(100);
        }

        Assert.Fail($"Condition was not met within {timeoutSeconds} seconds.");
    }

    private static async Task<bool> IsKeyVerifiedAsync(string cs, string keyId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT verified_at_utc IS NOT NULL FROM public.identity_key_references WHERE key_id = @id", conn);
        cmd.Parameters.AddWithValue("id", keyId);
        return await cmd.ExecuteScalarAsync() is true;
    }

    private static async Task<bool> HasAuditOutcomePrefixAsync(string cs, string prefix)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT EXISTS(SELECT 1 FROM public.account_audit WHERE method = 'signing_key' AND outcome LIKE @p)",
            conn);
        cmd.Parameters.AddWithValue("p", $"{prefix}%");
        return await cmd.ExecuteScalarAsync() is true;
    }

    private static ServerCredentials CreateCredentials(
        NpgsqlDataSource ds,
        ISecretStore store,
        IOptionsMonitor<SecretStoreOptions> secOpts,
        IOptions<OidcServerOptions> oidcOpts,
        KeyMaterialHealthProbe? probe = null,
        ILogger<SigningKeyManager>? logger = null)
    {
        var provider = new SecretStoreKeyMaterialProvider(store);
        var manager = new SigningKeyManager(() => ds, provider, secOpts, oidcOpts, TimeProvider.System, logger);
        return new ServerCredentials(
            provider,
            secOpts,
            new OptionsCache<OpenIddict.Server.OpenIddictServerOptions>(),
            probe ?? new KeyMaterialHealthProbe(),
            manager);
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public ConcurrentQueue<(LogLevel Level, string Message)> Entries { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Entries.Enqueue((logLevel, formatter(state, exception)));
    }

    private static async Task RunWithMigrationsEnvAsync(string deployerCs, Func<Task> action)
    {
        var priorConn = Environment.GetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION");
        var priorOverlap = Environment.GetEnvironmentVariable("OidcServer__KeyOverlapHours");
        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", deployerCs);
        try
        {
            await action();
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", priorConn);
            Environment.SetEnvironmentVariable("OidcServer__KeyOverlapHours", priorOverlap);
        }
    }

    private static async Task ProvisionExtraKeysAsync(string secretsPath, params string[] keyIds)
    {
        Dictionary<string, string> dict = File.Exists(secretsPath)
            ? JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(secretsPath))!
            : [with(StringComparer.Ordinal)];
        foreach (var id in keyIds)
        {
            dict[$"{SecretStoreKeyMaterialProvider.SigningKeyPrefix}{id}"] =
                SecretStoreKeyMaterialProvider.GenerateRsaPem();
        }

        await File.WriteAllTextAsync(secretsPath, JsonSerializer.Serialize(dict));
    }

    private sealed class ToggleFailureSecretStore(
        ISecretStore inner,
        Func<string, bool> shouldFail,
        ErrorOr.Error error) : ISecretStore
    {
        public Task<ErrorOr.ErrorOr<string>> GetSecretAsync(string secretName, CancellationToken cancellationToken) =>
            shouldFail(secretName)
                ? Task.FromResult<ErrorOr.ErrorOr<string>>(error)
                : inner.GetSecretAsync(secretName, cancellationToken);

        public Task<ErrorOr.ErrorOr<ErrorOr.Success>> SetSecretAsync(
            string secretName,
            string value,
            CancellationToken cancellationToken) =>
            inner.SetSecretAsync(secretName, value, cancellationToken);

        public Task<bool> SecretExistsAsync(string secretName, CancellationToken cancellationToken) =>
            inner.SecretExistsAsync(secretName, cancellationToken);

        public Task<bool> IsHealthyAsync(CancellationToken cancellationToken) =>
            inner.IsHealthyAsync(cancellationToken);
    }
}
