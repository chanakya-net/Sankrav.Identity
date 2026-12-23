using Azure;
using Azure.Security.KeyVault.Secrets;
using System.Diagnostics.Metrics;
using Sankrav.Identity.Infrastructure.Observability;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Xml.Linq;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Keys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class VaultRefreshTests
{
    private const string KeyName = "signing";
    private const string MasterPrefix = SecretStoreXmlEncryptor.MasterKeyPrefix;
    private readonly ISecretStore _store = Substitute.For<ISecretStore>();
    private readonly IOptionsMonitor<SecretStoreOptions> _options = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();

    [Fact]
    public async Task HealthProbe_CountsMetadataReadsWithoutExposingTheSecretName()
    {
        using var listener = new MeterListener();
        var reads = 0L;
        listener.SetMeasurementEventCallback<long>((_, value, tags, _) =>
        {
            if (tags.Length == 1 && tags[0].Key == "operation" && tags[0].Value is "secret_versions")
            {
                Interlocked.Add(ref reads, value);
            }
        });
        listener.EnableMeasurementEvents(IdentityTelemetry.VaultReads);
        listener.Start();
        var client = Substitute.For<SecretClient>();
        client.GetPropertiesOfSecretVersionsAsync("health", Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(403, "denied"));
        var store = new AzureKeyVaultSecretStore(client, "health");

        Assert.False(await store.IsHealthyAsync(default));
        Assert.True(Interlocked.Read(ref reads) > 0);
    }

    [Fact]
    public async Task SigningRefresh_ChecksLatestEveryTimeAndOnlyInitializesEachVersionOnce()
    {
        using var first = RSA.Create(2048);
        using var next = RSA.Create(2048);
        using var vault = new VaultHandler(first.ExportParameters(false));
        using var http = new HttpClient(vault);
        var sut = CreateSut(http);

        using var original = (await sut.LoadAsync(KeyName, CancellationToken.None)).Value;
        Assert.Equal(["/keys/signing", "/keys/signing/v1"], vault.Paths);
        vault.Paths.Clear();
        using var refreshed = (await sut.LoadAsync(KeyName, CancellationToken.None)).Value;
        Assert.NotSame(original, refreshed);
        Assert.Equal(first.ExportParameters(false).Modulus, refreshed.ExportParameters(false).Modulus);
        Assert.Equal(["/keys/signing"], vault.Paths);

        vault.Paths.Clear();
        vault.Version = "v2";
        vault.PublicKey = next.ExportParameters(false);
        using var rotated = (await sut.LoadAsync(KeyName, CancellationToken.None)).Value;
        Assert.Equal(next.ExportParameters(false).Modulus, rotated.ExportParameters(false).Modulus);
        Assert.Equal(["/keys/signing", "/keys/signing/v2"], vault.Paths);

        vault.Paths.Clear();
        vault.Enabled = false;
        var disabled = await sut.LoadAsync(KeyName, CancellationToken.None);
        Assert.Equal(Errors.KeyCustody.KeyNotFoundCode, disabled.FirstError.Code);
        Assert.Equal(["/keys/signing"], vault.Paths);
    }

    [Fact]
    public async Task RingRefresh_ReadsEachMasterOnceAndDetectsReplacementOnTheNextCheck()
    {
        using var services = CreateSut();
        var sut = new SecretStoreXmlDecryptor(services);
        var old = Encrypt("old");
        var active = Encrypt("active");
        _store.ClearReceivedCalls();

        await sut.VerifyKeyRingAsync([old, active, new XElement(active), new XElement(old)], CancellationToken.None);

        await _store.Received(1).GetSecretAsync(MasterPrefix + "old", Arg.Any<CancellationToken>());
        await _store.Received(1).GetSecretAsync(MasterPrefix + "active", Arg.Any<CancellationToken>());
        _store.GetSecretAsync(MasterPrefix + "active", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        await Assert.ThrowsAnyAsync<CryptographicException>(() => sut.VerifyKeyRingAsync([active], CancellationToken.None));
    }

    [Fact]
    public async Task RingRefresh_ChecksUnreferencedActiveKeyAndAuthenticatesEveryEntry()
    {
        using var services = CreateSut();
        var sut = new SecretStoreXmlDecryptor(services);
        var old = Encrypt("old");
        _options.CurrentValue.Returns(new SecretStoreOptions { ActiveDataProtectionKeyId = "new" });
        _store.GetSecretAsync(MasterPrefix + "new", Arg.Any<CancellationToken>()).Returns(Errors.KeyCustody.KeyNotFound);
        await Assert.ThrowsAsync<CryptographicException>(() => sut.VerifyKeyRingAsync([old], CancellationToken.None));
        await Assert.ThrowsAsync<CryptographicException>(() => sut.VerifyKeyRingAsync([], CancellationToken.None));

        _store.GetSecretAsync(MasterPrefix + "new", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        var tampered = new XElement(old);
        tampered.Element("tag")!.Value = Convert.ToBase64String(new byte[16]);
        await Assert.ThrowsAnyAsync<CryptographicException>(() => sut.VerifyKeyRingAsync([old, tampered], CancellationToken.None));
        await sut.VerifyKeyRingAsync([old], CancellationToken.None);
    }

    private static KeyVaultSigningKeys CreateSut(HttpClient http)
    {
        var options = new KeyClientOptions { Transport = new HttpClientTransport(http) };
        var vault = new Uri("https://fixture.vault.azure.net/");
        return new KeyVaultSigningKeys(new KeyClient(vault, Substitute.For<TokenCredential>(), options));
    }

    private ServiceProvider CreateSut()
    {
        var services = new ServiceCollection();
        services.AddSingleton(_store);
        services.AddSingleton(_options);
        services.AddSingleton(new KeyRingHealthProbe(_store, _options, TimeProvider.System));
        return services.BuildServiceProvider();
    }

    private XElement Encrypt(string id)
    {
        _options.CurrentValue.Returns(new SecretStoreOptions { ActiveDataProtectionKeyId = id });
        _store.GetSecretAsync(MasterPrefix + id, Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        var encryptor = new SecretStoreXmlEncryptor(_store, _options);
        return encryptor.Encrypt(new XElement("key", "test")).EncryptedElement;
    }

    private sealed class VaultHandler(RSAParameters initialKey) : HttpMessageHandler
    {
        public RSAParameters PublicKey { get; set; } = initialKey;
        public string Version { get; set; } = "v1";
        public bool Enabled { get; set; } = true;
        public List<string> Paths { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Paths.Add(request.RequestUri!.AbsolutePath.TrimEnd('/'));
            var key = new
            {
                kid = $"https://fixture.vault.azure.net/keys/{KeyName}/{Version}",
                kty = "RSA",
                key_ops = new[] { "sign", "verify" },
                n = Base64UrlEncoder.Encode(PublicKey.Modulus!),
                e = Base64UrlEncoder.Encode(PublicKey.Exponent!),
            };
            var payload = new { key, attributes = new { enabled = Enabled } };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(payload) });
        }
    }
}
