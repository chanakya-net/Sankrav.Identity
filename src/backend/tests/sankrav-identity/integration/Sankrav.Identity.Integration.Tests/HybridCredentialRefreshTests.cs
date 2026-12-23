using System.Text;
using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using NSubstitute;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Features.Health;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class HybridCredentialRefreshTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Current = "kid-local-2026-01";
    private const string Next = "kid-local-2026-02";
    private const string Encryption = "identity--encryption-key--enc-local-2026-01";
    private readonly string _directory = Directory.CreateTempSubdirectory().FullName;
    private string _deployer = null!;

    public void Dispose() => Directory.Delete(_directory, true);

    private async Task<IdentityHostFactory> CreateSutAsync()
    {
        var path = Path.Combine(_directory, "host.json");
        var database = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: path);
        _deployer = database.DeployerConnectionString;
        var store = new LocalFileSecretStore(Options.Create(new SecretStoreOptions { LocalStorePath = path }));
        var saved = await store.SetSecretAsync(
            SecretStoreKeyMaterialProvider.SigningKeyPrefix + Next,
            SecretStoreKeyMaterialProvider.GenerateRsaPem(),
            default);
        Assert.False(saved.IsError);
        return new IdentityHostFactory(database.HostRuntimeConnectionString, path, database.LatestMigrationId, new QueryCountInterceptor());
    }

    [Fact]
    public async Task ConfigChanges_RefreshKeysAndReportFullCheckAgeWithoutWaitingForTheHourlyTimer()
    {
        using var metrics = new MeterListener();
        var ages = new ConcurrentQueue<double>();
        var triggers = new ConcurrentQueue<string>();
        metrics.SetMeasurementEventCallback<double>((_, value, _, _) => ages.Enqueue(value));
        metrics.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "trigger" && tag.Value is string trigger)
                {
                    triggers.Enqueue(trigger);
                }
            }
        });
        metrics.EnableMeasurementEvents(IdentityTelemetry.CredentialCheckInterval);
        metrics.EnableMeasurementEvents(IdentityTelemetry.CredentialChecks);
        metrics.Start();
        await using var factory = await CreateSutAsync();
        await using var host = factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("CredentialRefresh:FullVerificationSeconds", "3600");
            b.UseSetting("OidcServer:EnableRegistryNotifications", "false");
        });
        var config = (IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>();
        var store = host.Services.GetRequiredService<ISecretStore>();
        var credentials = host.Services.GetRequiredService<ServerCredentials>();
        var ring = host.Services.GetRequiredService<KeyRingHealthProbe>();
        var readiness = host.Services.GetRequiredService<ReadinessCache>();
        var key = SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64();
        Assert.False((await store.SetSecretAsync(SecretStoreKeyMaterialProvider.EncryptionKeyPrefix + "updated", key, default)).IsError);
        config["SecretStore:ActiveEncryptionKeyId"] = " updated ";
        config["SecretStore:ValidationSigningKeyIds:0"] = Next;
        config.Reload();
        await WaitForAsync(() => Contains(credentials, Next));
        var options = new OpenIddict.Server.OpenIddictServerOptions();
        credentials.Configure(options);
        Assert.Equal("updated", Assert.Single(options.EncryptionCredentials).Key.KeyId);

        config["SecretStore:ActiveSigningKeyId"] = "unreadable";
        config.Reload();
        await WaitForAsync(() => credentials.ActiveSigningKeyId is null);
        config["SecretStore:ActiveSigningKeyId"] = Current;
        config.Reload();
        await WaitForAsync(() => credentials.ActiveSigningKeyId == Current);

        config["SecretStore:ActiveDataProtectionKeyId"] = "missing";
        config.Reload();
        await WaitForAsync(() => !ring.IsHealthy);
        config["SecretStore:ActiveDataProtectionKeyId"] = "dp-local-2026-01";
        config.Reload();
        await WaitForAsync(() => ring.IsHealthy);
        Assert.Contains("config", triggers);
        Assert.Contains(ages, age => age > 0);
        var generation = readiness.Generation;
        ring.RecordDecryptionFailure();
        Assert.True(readiness.Generation > generation);
        await WaitForAsync(() => ring.IsHealthy && !ring.HasDecryptionFailure);
    }

    [Fact]
    public async Task AdminInsert_VerifiesNextAndRetainsOneSignalDuringTheBlockedRead()
    {
        await using var factory = await CreateSutAsync();
        var vault = new PausingStore(new LocalFileSecretStore(Options.Create(new SecretStoreOptions
        {
            LocalStorePath = Path.Combine(_directory, "host.json"),
        })), Next);
        var skipped = 0;
        using var metrics = new MeterListener();
        metrics.SetMeasurementEventCallback<long>((_, _, _, _) => Interlocked.Increment(ref skipped));
        metrics.EnableMeasurementEvents(IdentityTelemetry.UnchangedKeyRegistry);
        metrics.Start();
        await using var host = factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("CredentialRefresh:FullVerificationSeconds", "3600");
            b.ConfigureServices(services => services.AddSingleton<ISecretStore>(vault));
        });
        var credentials = host.Services.GetRequiredService<ServerCredentials>();
        var hub = host.Services.GetRequiredService<RegistryNotificationHub>();
        await using var connection = new NpgsqlConnection(_deployer);
        await connection.OpenAsync();
        await using var insert = new NpgsqlCommand("""
            WITH inserted AS (
                INSERT INTO identity_key_references(key_id,algorithm,state,created_at_utc,state_changed_at_utc)
                VALUES ($1,'RS256','Next',now(),now()) RETURNING key_id
            )
            SELECT pg_notify('identity_key_registry_changed',key_id) FROM inserted
            """, connection);
        insert.Parameters.AddWithValue(Next);
        await insert.ExecuteNonQueryAsync();
        await vault.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var baseline = Volatile.Read(ref skipped);
        for (var i = 0; i < 20; i++)
        {
            await hub.NotifyKeyChangeAsync(default);
        }

        vault.Resume.SetResult();
        await WaitForAsync(() => Volatile.Read(ref skipped) > baseline);
        Assert.True(Contains(credentials, Next));
        const string verified = "SELECT verified_at_utc IS NOT NULL FROM identity_key_references WHERE key_id=$1";
        await using var stamp = new NpgsqlCommand(verified, connection);
        stamp.Parameters.AddWithValue(Next);
        Assert.Equal(true, await stamp.ExecuteScalarAsync());
        Assert.Equal(1, vault.Reads);
        Assert.Equal(baseline + 1, Volatile.Read(ref skipped));
    }

    [Fact]
    public async Task UncachedReplacement_WithdrawsDeniedKeyBeforeVaultReadAndReusesEncryption()
    {
        await using var factory = await CreateSutAsync();
        var local = factory.Services.GetRequiredService<ISecretStore>();
        var manager = factory.Services.GetRequiredService<SigningKeyManager>();
        var store = new PausingStore(local, Next);
        using var credentials = CreateCredentials(factory.Services, store);
        await credentials.LoadAsync(default);
        Assert.False((await manager.RegisterNextKeyAsync(Next, default)).IsError);
        Assert.False((await manager.DenyKeyAsync(Current, Next, default)).IsError);
        var encryptionReads = store.EncryptionReads;
        var refresh = credentials.RefreshAsync(CredentialCheck.Registry, default);
        await store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Null(credentials.ActiveSigningKeyId);
        Assert.False(credentials.TryGetJwksBytes(out _));
        store.Resume.SetResult();
        await refresh;
        Assert.Equal(Next, credentials.ActiveSigningKeyId);
        Assert.Equal(encryptionReads, store.EncryptionReads);
    }

    [Fact]
    public async Task RegistryChanges_ReachBothListeningAndDisconnectedHostsWithoutAnHourlyReload()
    {
        await using var factory = await CreateSutAsync();
        await using var listening = factory.WithWebHostBuilder(b => b.UseSetting("CredentialRefresh:FullVerificationSeconds", "3600"));
        await using var offline = factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("OidcServer:EnableRegistryNotifications", "false");
            b.UseSetting("CredentialRefresh:RegistryReconciliationSeconds", "5");
            b.UseSetting("CredentialRefresh:FullVerificationSeconds", "3600");
        });
        var first = listening.Services.GetRequiredService<ServerCredentials>();
        var second = offline.Services.GetRequiredService<ServerCredentials>();
        Assert.Equal(Current, first.ActiveSigningKeyId);
        Assert.Equal(Current, second.ActiveSigningKeyId);

        var manager = listening.Services.GetRequiredService<SigningKeyManager>();
        Assert.False((await manager.RegisterNextKeyAsync(Next, default)).IsError);
        await WaitForAsync(() => Contains(first, Next) && Contains(second, Next));
        Assert.False((await manager.DenyKeyAsync(Current, Next, default)).IsError);
        await WaitForAsync(() => first.ActiveSigningKeyId == Next && second.ActiveSigningKeyId == Next);
        Assert.False(Contains(first, Current));
        Assert.False(Contains(second, Current));
    }

    [Fact]
    public async Task ScheduledChecks_RevalidateSigningBeforeRecheckingEncryptionAndPersistedMasterKeys()
    {
        await using var factory = await CreateSutAsync();
        await using var host = factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("CredentialRefresh:RegistryReconciliationSeconds", "5");
            b.UseSetting("CredentialRefresh:SigningKeyVerificationSeconds", "5");
            b.UseSetting("CredentialRefresh:FullVerificationSeconds", "10");
        });
        var credentials = host.Services.GetRequiredService<ServerCredentials>();
        var ring = host.Services.GetRequiredService<KeyRingHealthProbe>();
        var store = host.Services.GetRequiredService<ISecretStore>();
        Assert.True(credentials.TryGetJwksBytes(out var original));
        Assert.True(ring.IsHealthy);

        // Only the isolated test vault changes. No registry update, notification or manual refresh.
        Assert.False((await store.SetSecretAsync(
            SecretStoreKeyMaterialProvider.SigningKeyPrefix + Current,
            SecretStoreKeyMaterialProvider.GenerateRsaPem(),
            default)).IsError);
        Assert.False((await store.SetSecretAsync(Encryption, "invalid", default)).IsError);
        var master = SecretStoreXmlEncryptor.MasterKeyPrefix + "dp-local-2026-01";
        Assert.False((await store.SetSecretAsync(master, "invalid", default)).IsError);

        await WaitForAsync(() => credentials.TryGetJwksBytes(out var updated) && !updated.Span.SequenceEqual(original.Span));
        Assert.Equal(Current, credentials.ActiveSigningKeyId);
        Assert.True(ring.IsHealthy);
        await WaitForAsync(() => credentials.ActiveSigningKeyId is null && !ring.IsHealthy);
    }

    [Fact]
    public async Task DenialDuringRefresh_IsAppliedBeforeReadingTheReplacementAndCannotBeReplayed()
    {
        await using var factory = await CreateSutAsync();
        var local = factory.Services.GetRequiredService<ISecretStore>();
        var manager = factory.Services.GetRequiredService<SigningKeyManager>();
        var store = Substitute.For<ISecretStore>();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var hold = false;
        store.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(async call =>
        {
            var name = call.ArgAt<string>(0);
            if (hold && name == SecretStoreKeyMaterialProvider.SigningKeyPrefix + Current)
            {
                entered.TrySetResult();
                await resume.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }

            return await local.GetSecretAsync(name, call.ArgAt<CancellationToken>(1));
        });

        using var credentials = CreateCredentials(factory.Services, store);
        Assert.False((await manager.RegisterNextKeyAsync(Next, default)).IsError);
        await credentials.LoadAsync(default);
        Assert.True(Contains(credentials, Next));
        hold = true;
        var inflight = credentials.RefreshAsync(CredentialCheck.Signing, default);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False((await manager.DenyKeyAsync(Current, Next, default)).IsError);
        var queued = credentials.RefreshAsync(CredentialCheck.Registry, default);
        Assert.False(queued.IsCompleted);
        resume.SetResult();
        await Task.WhenAll(inflight, queued);
        Assert.Equal(Next, credentials.ActiveSigningKeyId);
        Assert.False(Contains(credentials, Current));
        await credentials.RefreshAsync(CredentialCheck.Registry, default);
        Assert.False(Contains(credentials, Current));
    }

    [Fact]
    public async Task UnchangedRegistry_SkipsVaultAndSigningChecksStillDetectDirectChanges()
    {
        await using var factory = await CreateSutAsync();
        var store = Substitute.For<ISecretStore>();
        var local = factory.Services.GetRequiredService<ISecretStore>();
        store.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(call => local.GetSecretAsync(call.ArgAt<string>(0), call.ArgAt<CancellationToken>(1)));
        using var credentials = CreateCredentials(factory.Services, store);
        await credentials.LoadAsync(default);
        Assert.Equal(Current, credentials.ActiveSigningKeyId);
        store.ClearReceivedCalls();

        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => credentials.RefreshAsync(CredentialCheck.Registry, default)));
        await store.DidNotReceiveWithAnyArgs().GetSecretAsync(default!, default);

        var signing = SecretStoreKeyMaterialProvider.SigningKeyPrefix + Current;
        await credentials.RefreshAsync(CredentialCheck.Signing, default);
        await store.Received(1).GetSecretAsync(signing, Arg.Any<CancellationToken>());
        await store.DidNotReceive().GetSecretAsync(Encryption, Arg.Any<CancellationToken>());

        store.GetSecretAsync(Encryption, Arg.Any<CancellationToken>()).Returns(Errors.KeyCustody.KeyNotFound);
        await credentials.RefreshAsync(CredentialCheck.Signing, default);
        Assert.Equal(Current, credentials.ActiveSigningKeyId);
        await credentials.LoadAsync(default);
        Assert.Null(credentials.ActiveSigningKeyId);

        store.GetSecretAsync(Encryption, Arg.Any<CancellationToken>()).Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        await credentials.RefreshAsync(CredentialCheck.Registry, default);
        Assert.Equal(Current, credentials.ActiveSigningKeyId);
        store.GetSecretAsync(signing, Arg.Any<CancellationToken>()).Returns(Errors.Platform.SecretStoreUnavailable);
        await credentials.RefreshAsync(CredentialCheck.Signing, default);
        Assert.True(credentials.NeedsFastRetry);
        store.GetSecretAsync(signing, Arg.Any<CancellationToken>()).Returns(call => local.GetSecretAsync(signing, default));
        await credentials.RefreshAsync(CredentialCheck.Registry, default);
        Assert.False(credentials.NeedsFastRetry);
        store.GetSecretAsync(signing, Arg.Any<CancellationToken>()).Returns(Errors.KeyCustody.KeyNotFound);
        await credentials.RefreshAsync(CredentialCheck.Signing, default);
        Assert.False(credentials.TryGetJwksBytes(out _));
    }

    private static ServerCredentials CreateCredentials(IServiceProvider services, ISecretStore store)
    {
        var options = services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>();
        var provider = new SecretStoreKeyMaterialProvider(store);
        var manager = new SigningKeyManager(
            services.GetRequiredService<Func<NpgsqlDataSource>>(),
            provider,
            options,
            services.GetRequiredService<IOptions<OidcServerOptions>>(),
            TimeProvider.System);
        return new ServerCredentials(
            provider,
            options,
            new OptionsCache<OpenIddict.Server.OpenIddictServerOptions>(),
            new KeyMaterialHealthProbe(),
            manager);
    }

    private sealed class PausingStore(ISecretStore inner, string blockedKey) : ISecretStore
    {
        private int _reads;
        private int _encryptionReads;
        public int Reads => Volatile.Read(ref _reads);
        public int EncryptionReads => Volatile.Read(ref _encryptionReads);
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<ErrorOr.ErrorOr<string>> GetSecretAsync(string secretName, CancellationToken cancellationToken)
        {
            if (secretName == SecretStoreKeyMaterialProvider.SigningKeyPrefix + blockedKey)
            {
                Interlocked.Increment(ref _reads);
                Entered.TrySetResult();
                await Resume.Task.WaitAsync(TimeSpan.FromSeconds(12), cancellationToken);
            }
            else if (secretName == Encryption)
            {
                Interlocked.Increment(ref _encryptionReads);
            }

            return await inner.GetSecretAsync(secretName, cancellationToken);
        }

        public Task<ErrorOr.ErrorOr<ErrorOr.Success>> SetSecretAsync(
            string secretName,
            string value,
            CancellationToken cancellationToken) =>
            inner.SetSecretAsync(secretName, value, cancellationToken);

        public Task<bool> SecretExistsAsync(string secretName, CancellationToken cancellationToken) =>
            inner.SecretExistsAsync(secretName, cancellationToken);

        public Task<bool> IsHealthyAsync(CancellationToken cancellationToken) => inner.IsHealthyAsync(cancellationToken);
    }

    private static bool Contains(ServerCredentials credentials, string id) =>
        credentials.TryGetJwksBytes(out var bytes) && Encoding.UTF8.GetString(bytes.Span).Contains(id, StringComparison.Ordinal);

    private static async Task WaitForAsync(Func<bool> condition)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        while (!condition())
        {
            await Task.Delay(50, deadline.Token);
        }
    }
}
