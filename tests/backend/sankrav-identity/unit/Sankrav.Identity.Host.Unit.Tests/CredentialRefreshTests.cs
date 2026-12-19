using Azure;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Options;
using NSubstitute.ExceptionExtensions;
using NSubstitute;
using OpenIddict.Server;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class CredentialRefreshTests
{
    private readonly ISecretStore _store = Substitute.For<ISecretStore>();
    private readonly IOptionsMonitor<SecretStoreOptions> _settings = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
    private readonly KeyMaterialHealthProbe _health = new();
    private readonly OptionsCache<OpenIddictServerOptions> _cache = new();

    private ServerCredentials CreateSut(ISecretStore? store = null) =>
        new(new SecretStoreKeyMaterialProvider(store ?? _store), _settings, _cache, _health);

    [Fact]
    public async Task Credentials_ReplaceCompleteSetsAndWithdrawOnLoss()
    {
        _store.GetSecretAsync("identity--signing-key--old", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateRsaPem());
        _store.GetSecretAsync("identity--signing-key--now", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateRsaPem());
        _store.GetSecretAsync("identity--encryption-key--new", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        _store.GetSecretAsync("identity--encryption-key--enc", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        var initial = new SecretStoreOptions { ActiveSigningKeyId = "old", ActiveEncryptionKeyId = "enc" };
        _settings.CurrentValue.Returns(initial);
        using var sut = CreateSut();
        await sut.LoadAsync(default);
        var options = new OpenIddictServerOptions();
        sut.Configure(options);
        Assert.Equal("old", Assert.Single(options.SigningCredentials).Key.KeyId);
        Assert.Equal("enc", Assert.Single(options.EncryptionCredentials).Key.KeyId);
        _cache.TryAdd("", options);

        _settings.CurrentValue.Returns(new SecretStoreOptions
        {
            ActiveSigningKeyId = "now",
            ActiveEncryptionKeyId = "new",
            ValidationSigningKeyIds = [" old ", "old", "now "],
        });
        await sut.LoadAsync(default);
        var refreshed = _cache.GetOrAdd("", () => new OpenIddictServerOptions());
        Assert.NotSame(options, refreshed);
        sut.Configure(refreshed);
        Assert.Equal(["now", "old"], refreshed.SigningCredentials.Select(c => c.Key.KeyId));
        Assert.Equal("new", Assert.Single(refreshed.EncryptionCredentials).Key.KeyId);
        Assert.True(_health.IsHealthy);

        _store.GetSecretAsync("identity--signing-key--old", Arg.Any<CancellationToken>()).Returns(Errors.KeyCustody.KeyNotFound);
        await sut.LoadAsync(default);
        Assert.False(_health.IsHealthy);
        Assert.Throws<InvalidOperationException>(() => sut.Configure(new OpenIddictServerOptions()));

        _settings.CurrentValue.Returns(new SecretStoreOptions
        {
            ActiveSigningKeyId = "now",
            ActiveEncryptionKeyId = "enc",
            ValidationSigningKeyIds = [" "],
        });
        await sut.LoadAsync(default);
        Assert.False(_health.IsHealthy);
        _settings.CurrentValue.ValidationSigningKeyIds = [];
        await sut.LoadAsync(default);
        Assert.True(_health.IsHealthy);
    }

    [Fact]
    public async Task TransientLoss_DrainsWithoutEvictingKeysUntilDefinitiveLoss()
    {
        _settings.CurrentValue.Returns(new SecretStoreOptions { ActiveSigningKeyId = "a", ActiveEncryptionKeyId = "b" });
        _store.GetSecretAsync("identity--signing-key--a", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateRsaPem());
        var response = _store.GetSecretAsync("identity--encryption-key--b", Arg.Any<CancellationToken>());
        response.Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        using var sut = CreateSut();
        await sut.LoadAsync(default);
        var initial = new OpenIddictServerOptions();
        sut.Configure(initial);
        _cache.TryAdd("", initial);

        _store.GetSecretAsync("identity--encryption-key--b", Arg.Any<CancellationToken>())
            .Returns(Errors.Platform.SecretStoreUnavailable);
        await sut.LoadAsync(default);
        Assert.False(_health.IsHealthy);
        Assert.Same(initial, _cache.GetOrAdd("", () => new OpenIddictServerOptions()));
        _store.GetSecretAsync("identity--encryption-key--b", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        await sut.LoadAsync(default);
        Assert.True(_health.IsHealthy);
        initial = new OpenIddictServerOptions();
        sut.Configure(initial);
        Assert.True(_cache.TryAdd("", initial));
        _store.GetSecretAsync("identity--encryption-key--b", Arg.Any<CancellationToken>())
            .Returns(Task.FromException<ErrorOr.ErrorOr<string>>(new HttpRequestException()));
        await sut.LoadAsync(default);
        Assert.False(_health.IsHealthy);
        Assert.Same(initial, _cache.GetOrAdd("", () => new OpenIddictServerOptions()));
        var retained = new OpenIddictServerOptions();
        sut.Configure(retained);
        Assert.Same(initial.EncryptionCredentials[0], retained.EncryptionCredentials[0]);
        Assert.Same(initial.SigningCredentials[0], retained.SigningCredentials[0]);
        _store.GetSecretAsync("identity--encryption-key--b", Arg.Any<CancellationToken>())
            .Returns(Errors.KeyCustody.KeyMaterialInvalid);
        await sut.LoadAsync(default);
        Assert.Throws<InvalidOperationException>(() => sut.Configure(new OpenIddictServerOptions()));
    }

    [Theory]
    [InlineData("identity--signing-key--a")]
    [InlineData("identity--encryption-key--b")]
    [InlineData(null)]
    public async Task DisabledVaultSecretOrInvalidOptions_WithdrawsLoadedKeysAndEvictsOptions(string? disabled)
    {
        var client = Substitute.For<SecretClient>();
        var vault = new AzureKeyVaultSecretStore(client, "health");
        _settings.CurrentValue.Returns(new SecretStoreOptions { ActiveSigningKeyId = "a", ActiveEncryptionKeyId = "b" });
        var signing = new KeyVaultSecret("identity--signing-key--a", SecretStoreKeyMaterialProvider.GenerateRsaPem());
        var encryption = new KeyVaultSecret("identity--encryption-key--b", SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        foreach (var secret in new[] { signing, encryption })
        {
            client.GetSecretAsync(secret.Name, null, Arg.Any<CancellationToken>())
                .Returns(Response.FromValue(secret, Substitute.For<Response>()));
        }

        using var sut = CreateSut(vault);
        await sut.LoadAsync(default);
        var initial = new OpenIddictServerOptions();
        sut.Configure(initial);
        Assert.True(_health.IsHealthy);
        Assert.True(_cache.TryAdd("", initial));
        if (disabled is null)
        {
            _settings.CurrentValue.Throws(new OptionsValidationException("", typeof(SecretStoreOptions), ["Invalid"]));
        }
        else
        {
            client.GetSecretAsync(disabled, null, Arg.Any<CancellationToken>())
                .Throws(new RequestFailedException(403, "SecretDisabled"));
            Assert.Equal(Errors.KeyCustody.VaultAccessDeniedCode, (await vault.GetSecretAsync(disabled, default)).FirstError.Code);
        }

        await sut.LoadAsync(default);
        Assert.False(_health.IsHealthy);
        Assert.NotSame(initial, _cache.GetOrAdd("", () => new OpenIddictServerOptions()));
        Assert.Throws<InvalidOperationException>(() => sut.Configure(new OpenIddictServerOptions()));
    }

    [Fact]
    public async Task ConcurrentRefresh_SerializesReadsAndLeavesLatestCompleteSet()
    {
        _settings.CurrentValue.Returns(new SecretStoreOptions { ActiveSigningKeyId = "old", ActiveEncryptionKeyId = "enc" });
        var first = new TaskCompletionSource<ErrorOr.ErrorOr<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var newPem = SecretStoreKeyMaterialProvider.GenerateRsaPem();
        _store.GetSecretAsync("identity--signing-key--old", Arg.Any<CancellationToken>()).Returns(first.Task);
        _store.GetSecretAsync("identity--signing-key--new", Arg.Any<CancellationToken>()).Returns(newPem);
        _store.GetSecretAsync("identity--encryption-key--enc", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        using var sut = CreateSut();
        var loading = sut.LoadAsync(default);
        _settings.CurrentValue.Returns(new SecretStoreOptions { ActiveSigningKeyId = "new", ActiveEncryptionKeyId = "enc" });
        var waiting = sut.LoadAsync(default);
        Assert.False(waiting.IsCompleted);
        await _store.DidNotReceive().GetSecretAsync("identity--signing-key--new", Arg.Any<CancellationToken>());
        first.SetResult(SecretStoreKeyMaterialProvider.GenerateRsaPem());
        await Task.WhenAll(loading, waiting);
        var options = new OpenIddictServerOptions();
        sut.Configure(options);
        Assert.Equal("new", Assert.Single(options.SigningCredentials).Key.KeyId);
        Assert.Equal("enc", Assert.Single(options.EncryptionCredentials).Key.KeyId);
    }

    [Fact]
    public async Task ConcurrentAccountDigests_ShareOnePendingRead()
    {
        var pending = new TaskCompletionSource<ErrorOr.ErrorOr<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var requested = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _store.GetSecretAsync("account-proof-v1", Arg.Any<CancellationToken>()).Returns(_ =>
        {
            requested.TrySetResult();
            return pending.Task;
        });
        var secrets = new AccountSecrets(_store);
        var callers = new Thread[4];
        using var ready = new CountdownEvent(callers.Length);
        var reads = Enumerable.Range(0, callers.Length).Select(index => Task.Factory.StartNew(
            () =>
            {
                callers[index] = Thread.CurrentThread;
                ready.Signal();
                return secrets.Digest("scope", "payload");
            },
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default)).ToArray();
        try
        {
            Assert.True(ready.Wait(TimeSpan.FromSeconds(5)));
            await requested.Task.WaitAsync(TimeSpan.FromSeconds(5));
            // The dedicated callers have no other wait between signalling and returning their digest.
            Assert.True(SpinWait.SpinUntil(
                () => callers.All(thread => (thread.ThreadState & ThreadState.WaitSleepJoin) != 0),
                TimeSpan.FromSeconds(5)));
            Assert.All(reads, read => Assert.False(read.IsCompleted));
            await _store.Received(1).GetSecretAsync("account-proof-v1", Arg.Any<CancellationToken>());
        }
        finally
        {
            pending.SetResult(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        }

        var results = await Task.WhenAll(reads);
        Assert.All(results, result => Assert.Equal(results[0], result));
        await _store.Received(1).GetSecretAsync("account-proof-v1", Arg.Any<CancellationToken>());
    }

    [Fact]
    public void AccountSecrets_FirstReadFailureCanRecover()
    {
        _store.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Errors.Platform.SecretStoreUnavailable, SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        var secrets = new AccountSecrets(_store);
        Assert.Throws<InvalidOperationException>(() => secrets.Seal("test", "body"));
        Assert.Equal(("test", "body"), secrets.Open(secrets.Seal("test", "body")));
        _store.GetSecretAsync("account-proof-v1", Arg.Is<CancellationToken>(ct => ct.CanBeCanceled))
            .Returns(Errors.Platform.SecretStoreUnavailable, SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        Assert.Throws<InvalidOperationException>(() => secrets.Digest("test", "value"));
        Assert.Equal(secrets.Digest("test", "value"), secrets.Digest("test", "value"));
    }

    [Fact]
    public async Task InternalCredentialCache_NegativelyCachesWrappedMissingSecrets()
    {
        var client = Substitute.For<SecretClient>();
        var vault = new AzureKeyVaultSecretStore(client, "health");
        var cache = new InternalServiceCredentialCache(new ServiceCredentialProvider(vault), TimeProvider.System);
        client.GetSecretAsync(Arg.Any<string>(), null, Arg.Any<CancellationToken>())
            .Throws(new AggregateException(new HttpRequestException(), new RequestFailedException(404, "missing")));
        for (var i = 0; i < 2; i++)
        {
            var result = await cache.GetCredentialAsync(ServiceCredentialPurpose.TestSink, "host", default);
            Assert.Equal(Errors.KeyCustody.CredentialNotFoundCode, result.FirstError.Code);
        }

        await client.Received(1).GetSecretAsync(Arg.Any<string>(), null, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task InternalCredentialCache_DoesNotKeepTransportFailures()
    {
        _store.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(Errors.Platform.SecretStoreUnavailable, "fresh");
        var cache = new InternalServiceCredentialCache(new ServiceCredentialProvider(_store), TimeProvider.System);
        const ServiceCredentialPurpose purpose = ServiceCredentialPurpose.TestSink;
        Assert.True((await cache.GetCredentialAsync(purpose, "host", default)).IsError);
        Assert.Equal("fresh", (await cache.GetCredentialAsync(purpose, "host", default)).Value);
    }

    [Fact]
    public async Task Rotation_InvalidatesCachedAbsenceAndPreviousKey()
    {
        var provider = new ServiceCredentialProvider(_store);
        var cache = new InternalServiceCredentialCache(provider, TimeProvider.System);
        const ServiceCredentialPurpose purpose = ServiceCredentialPurpose.TestSink;
        _store.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Errors.KeyCustody.KeyNotFound, "first", "second");
        _store.SetSecretAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(ErrorOr.Result.Success);
        Assert.True((await cache.GetCredentialAsync(purpose, "host", default)).IsError);
        Assert.True((await cache.GetCredentialAsync(purpose, "host", default)).IsError);
        foreach (var value in new[] { "first", "second" })
        {
            await provider.RotateCredentialAsync(purpose, "host", value, default);
            Assert.Equal(value, (await cache.GetCredentialAsync(purpose, "host", default)).Value);
        }
    }
}
