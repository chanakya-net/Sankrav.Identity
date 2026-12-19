using Microsoft.Extensions.Options;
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

    private ServerCredentials CreateSut() => new(new SecretStoreKeyMaterialProvider(_store), _settings, _cache, _health);

    [Fact]
    public async Task Credentials_ReplaceCompleteSetsAndWithdrawOnLoss()
    {
        var pem = SecretStoreKeyMaterialProvider.GenerateRsaPem();
        _store.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(pem);
        _store.GetSecretAsync("identity--encryption-key--enc", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        var initial = new SecretStoreOptions { ActiveSigningKeyId = "old", ActiveEncryptionKeyId = "enc" };
        _settings.CurrentValue.Returns(initial);
        using var sut = CreateSut();
        await sut.LoadAsync(default);
        var options = new OpenIddictServerOptions();
        sut.Configure(options);
        Assert.Equal("old", Assert.Single(options.SigningCredentials).Key.KeyId);
        _cache.TryAdd("", options);

        _settings.CurrentValue.Returns(new SecretStoreOptions
        {
            ActiveSigningKeyId = "now",
            ActiveEncryptionKeyId = "enc",
            ValidationSigningKeyIds = [" old ", "old", "now "],
        });
        await sut.LoadAsync(default);
        var refreshed = _cache.GetOrAdd("", () => new OpenIddictServerOptions());
        Assert.NotSame(options, refreshed);
        sut.Configure(refreshed);
        Assert.Equal(["now", "old"], refreshed.SigningCredentials.Select(c => c.Key.KeyId));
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
    public void AccountSecrets_FirstReadFailureCanRecover()
    {
        _store.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Errors.Platform.SecretStoreUnavailable, SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        var secrets = new AccountSecrets(_store);
        Assert.Throws<InvalidOperationException>(() => secrets.Seal("test", "body"));
        Assert.Equal(("test", "body"), secrets.Open(secrets.Seal("test", "body")));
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
