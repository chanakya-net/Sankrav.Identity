using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using NSubstitute;
using Sankrav.Identity.Application.Common.Interfaces;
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

    public void Dispose() => Directory.Delete(_directory, true);

    private async Task<IdentityHostFactory> CreateSutAsync()
    {
        var path = Path.Combine(_directory, "host.json");
        var database = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: path);
        var store = new LocalFileSecretStore(Options.Create(new SecretStoreOptions { LocalStorePath = path }));
        var saved = await store.SetSecretAsync(
            SecretStoreKeyMaterialProvider.SigningKeyPrefix + Next,
            SecretStoreKeyMaterialProvider.GenerateRsaPem(),
            default);
        Assert.False(saved.IsError);
        return new IdentityHostFactory(database.HostRuntimeConnectionString, path, database.LatestMigrationId, new QueryCountInterceptor());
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
        await credentials.LoadAsync(default);
        Assert.Equal(Current, credentials.ActiveSigningKeyId);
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
