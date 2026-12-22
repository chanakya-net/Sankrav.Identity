using System.Security.Cryptography;
using System.Text.Json;
using System.Xml.Linq;
using Azure;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Features.Health;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;
using Sankrav.Identity.Infrastructure.Serialization;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class SecretStoreAndKeyCustodyTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        $"sankrav-id-secrets-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private LocalFileSecretStore CreateLocalStore(out SecretStoreOptions options)
    {
        options = new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = Path.Combine(_tempDir, "secrets.json"),
            ActiveSigningKeyId = "kid-unit-1",
            ActiveEncryptionKeyId = "enc-unit-1",
            ActiveDataProtectionKeyId = "dp-unit-v1",
        };
        return new LocalFileSecretStore(Options.Create(options));
    }

    [Fact]
    public async Task LocalFileSecretStore_RoundTripsSecretsAndTracksHealth()
    {
        var store = CreateLocalStore(out var options);

        Assert.False(await store.IsHealthyAsync(CancellationToken.None));
        Assert.Equal(Errors.KeyCustody.KeyNotFoundCode,
            (await store.GetSecretAsync("missing", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyIdRequiredCode,
            (await store.GetSecretAsync(" ", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyIdRequiredCode,
            (await store.SetSecretAsync(" ", "v", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalidCode,
            (await store.SetSecretAsync("k", "", CancellationToken.None)).FirstError.Code);

        var setResult = await store.SetSecretAsync("test-secret", "super-value", CancellationToken.None);
        var getResult = await store.GetSecretAsync("test-secret", CancellationToken.None);

        Assert.False(setResult.IsError);
        Assert.Equal("super-value", getResult.Value);
        Assert.True(await store.SecretExistsAsync("test-secret", CancellationToken.None));
        Assert.False(await store.SecretExistsAsync("missing", CancellationToken.None));
        Assert.False(await store.SecretExistsAsync(" ", CancellationToken.None));
        Assert.True(await store.IsHealthyAsync(CancellationToken.None));

        await File.WriteAllTextAsync(options.LocalStorePath, "{invalid-json");
        Assert.False(await store.IsHealthyAsync(CancellationToken.None));
        Assert.False(await store.SecretExistsAsync("test-secret", CancellationToken.None));
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_HandlesSuccessNotFoundAndOutage()
    {
        var client = Substitute.For<SecretClient>();
        var response = Response.FromValue(new KeyVaultSecret("k1", "val-1"), Substitute.For<Response>());
        client.GetSecretAsync("k1", null, Arg.Any<CancellationToken>()).Returns(response);
        client.GetSecretAsync("missing", null, Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(404, "Not found"));
        client.GetSecretAsync("outage", null, Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(503, "Unavailable"));
        client.SetSecretAsync("k2", "v2", Arg.Any<CancellationToken>())
            .Returns(Response.FromValue(new KeyVaultSecret("k2", "v2"), Substitute.For<Response>()));
        client.SetSecretAsync("fail", "v2", Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(503, "Unavailable"));

        var enabledProps = new SecretProperties("k1") { Enabled = true };
        var page = Page<SecretProperties>.FromValues([enabledProps], null, Substitute.For<Response>());
        client.GetPropertiesOfSecretVersionsAsync("k1", Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages([page]));
        client.GetPropertiesOfSecretVersionsAsync("missing", Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(404, "Not found"));

        var sut = new AzureKeyVaultSecretStore(client, "k1");

        Assert.Equal("val-1", (await sut.GetSecretAsync("k1", CancellationToken.None)).Value);
        Assert.Equal(Errors.KeyCustody.KeyNotFoundCode,
            (await sut.GetSecretAsync("missing", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.Platform.SecretStoreUnavailableCode,
            (await sut.GetSecretAsync("outage", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyIdRequiredCode,
            (await sut.GetSecretAsync(" ", CancellationToken.None)).FirstError.Code);
        Assert.False((await sut.SetSecretAsync("k2", "v2", CancellationToken.None)).IsError);
        Assert.Equal(Errors.Platform.SecretStoreUnavailableCode,
            (await sut.SetSecretAsync("fail", "v2", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyIdRequiredCode,
            (await sut.SetSecretAsync(" ", "v2", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalidCode,
            (await sut.SetSecretAsync("k2", "", CancellationToken.None)).FirstError.Code);
        Assert.True(await sut.SecretExistsAsync("k1", CancellationToken.None));
        Assert.False(await sut.SecretExistsAsync("missing", CancellationToken.None));
        Assert.False(await sut.SecretExistsAsync(" ", CancellationToken.None));
        Assert.True(await sut.IsHealthyAsync(CancellationToken.None));

        var clientOptions = AzureKeyVaultSecretStore.CreateClientOptions();
        Assert.Equal(TimeSpan.FromSeconds(4), clientOptions.Retry.NetworkTimeout);
        Assert.Equal(1, clientOptions.Retry.MaxRetries);
        Assert.Equal(TimeSpan.FromMilliseconds(200), clientOptions.Retry.Delay);
        Assert.Equal(TimeSpan.FromSeconds(1), clientOptions.Retry.MaxDelay);
        Assert.Equal(Azure.Core.RetryMode.Exponential, clientOptions.Retry.Mode);
        Assert.NotNull(AzureKeyVaultSecretStore.Create("https://kv-test.vault.azure.net/", "k1"));
    }

    [Theory]
    [InlineData(400, Errors.KeyCustody.KeyMaterialInvalidCode)]
    [InlineData(409, Errors.KeyCustody.KeyMaterialInvalidCode)]
    [InlineData(401, Errors.KeyCustody.VaultAccessDeniedCode)]
    [InlineData(403, Errors.KeyCustody.VaultAccessDeniedCode)]
    [InlineData(404, Errors.KeyCustody.KeyNotFoundCode)]
    [InlineData(429, Errors.Platform.SecretStoreUnavailableCode)]
    public async Task VaultReadsAndWrites_ClassifyStatusAcrossRetryAttempts(int status, string code)
    {
        var failure = new RequestFailedException(status, "fixture");
        var wrapped = new AggregateException(new HttpRequestException(), new AggregateException(failure));
        foreach (var exception in new Exception[] { failure, wrapped })
        {
            var client = Substitute.For<SecretClient>();
            var vault = new AzureKeyVaultSecretStore(client, "health");
            client.GetSecretAsync("read", null, Arg.Any<CancellationToken>()).Throws(exception);
            client.SetSecretAsync("write", "data", Arg.Any<CancellationToken>()).Throws(exception);
            client.GetPropertiesOfSecretVersionsAsync("health", Arg.Any<CancellationToken>()).Throws(exception);
            var read = await vault.GetSecretAsync("read", default);
            Assert.Equal(code, read.FirstError.Code);
            Assert.Equal(code, (await vault.SetSecretAsync("write", "data", default)).FirstError.Code);
            Assert.False(await vault.IsHealthyAsync(default));
            if (status is 401 or 403)
            {
                Assert.Equal(ErrorOr.ErrorType.Failure, read.FirstError.Type);
            }
        }
    }

    [Fact]
    public async Task TransientFailureWithNestedEmptyAggregate_DoesNotInvalidateKeyMaterial()
    {
        var failure = new AggregateException(new HttpRequestException(), new AggregateException());
        Assert.True(SecretTransport.IsUnavailable(failure, default));
        Assert.False(SecretTransport.IsUnavailable(new AggregateException(new AggregateException()), default));
        var client = Substitute.For<SecretClient>();
        var vault = new AzureKeyVaultSecretStore(client, "health");
        client.GetSecretAsync("read", null, Arg.Any<CancellationToken>()).Throws(failure);
        client.SetSecretAsync("write", "data", Arg.Any<CancellationToken>()).Throws(failure);
        var read = await vault.GetSecretAsync("read", default);
        var write = await vault.SetSecretAsync("write", "data", default);
        Assert.Equal(Errors.Platform.SecretStoreUnavailableCode, read.FirstError.Code);
        Assert.Equal(Errors.Platform.SecretStoreUnavailableCode, write.FirstError.Code);
    }

    [Fact]
    public async Task VaultReadsAndWrites_PreserveCallerCancellation()
    {
        var token = new CancellationToken(canceled: true);
        foreach (var failure in new Exception[]
        {
            new OperationCanceledException(token),
            new RequestFailedException(403, "fixture"),
            new AggregateException(new HttpRequestException(), new AggregateException()),
        })
        {
            var client = Substitute.For<SecretClient>();
            var vault = new AzureKeyVaultSecretStore(client, "health");
            client.GetSecretAsync("read", null, token).Throws(failure);
            client.SetSecretAsync("write", "data", token).Throws(failure);
            var read = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vault.GetSecretAsync("read", token));
            var write = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vault.SetSecretAsync("write", "data", token));
            Assert.Equal(token, read.CancellationToken);
            Assert.Equal(token, write.CancellationToken);
        }
    }

    [Fact]
    public async Task MixedVaultFailures_PrioritizeAccessDenialThenMissingKey()
    {
        var client = Substitute.For<SecretClient>();
        var vault = new AzureKeyVaultSecretStore(client, "health");
        var missing = new RequestFailedException(404, "missing");
        var rejected = new RequestFailedException(409, "conflict");
        var denied = new RequestFailedException(403, "denied");
        client.GetSecretAsync("missing", null, Arg.Any<CancellationToken>())
            .Throws(new AggregateException(missing, rejected));
        client.GetSecretAsync("denied", null, Arg.Any<CancellationToken>())
            .Throws(new AggregateException(missing, new AggregateException(rejected, denied)));
        Assert.Equal(Errors.KeyCustody.KeyNotFoundCode, (await vault.GetSecretAsync("missing", default)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.VaultAccessDeniedCode, (await vault.GetSecretAsync("denied", default)).FirstError.Code);
    }

    [Fact]
    public async Task UnrelatedAggregateFailures_EscapeTheVaultBoundary()
    {
        foreach (var exception in new[]
        {
            new AggregateException(),
            new AggregateException(new InvalidOperationException()),
            new AggregateException(new RequestFailedException(403, "denied"), new AggregateException(new InvalidOperationException())),
        })
        {
            var client = Substitute.For<SecretClient>();
            var vault = new AzureKeyVaultSecretStore(client, "health");
            client.GetSecretAsync("read", null, Arg.Any<CancellationToken>()).Throws(exception);
            client.SetSecretAsync("write", "data", Arg.Any<CancellationToken>()).Throws(exception);
            client.GetPropertiesOfSecretVersionsAsync("health", Arg.Any<CancellationToken>()).Throws(exception);
            await Assert.ThrowsAsync<AggregateException>(() => vault.GetSecretAsync("read", default));
            await Assert.ThrowsAsync<AggregateException>(() => vault.SetSecretAsync("write", "data", default));
            await Assert.ThrowsAsync<AggregateException>(() => vault.IsHealthyAsync(default));
        }
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(408, true)]
    [InlineData(429, true)]
    [InlineData(500, true)]
    [InlineData(503, true)]
    [InlineData(401, false)]
    [InlineData(403, false)]
    [InlineData(404, false)]
    public void VaultFailures_OnlyTransportErrorsAreTransient(int status, bool transient)
    {
        var error = new RequestFailedException(status, "fixture");
        Assert.Equal(transient, SecretTransport.IsUnavailable(error, default));
        Assert.Equal(transient, SecretTransport.IsUnavailable(new AggregateException(new HttpRequestException(), error), default));
    }

    [Fact]
    public async Task InvalidReload_WithdrawsRingHealthAndInvalidatesReadiness()
    {
        var store = Substitute.For<ISecretStore>();
        store.IsHealthyAsync(Arg.Any<CancellationToken>()).Returns(true);
        var settings = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
        settings.CurrentValue.Throws(new OptionsValidationException("", typeof(SecretStoreOptions), ["Invalid key ID"]));
        var ring = new KeyRingHealthProbe(store, settings, TimeProvider.System);
        ring.MarkHealthy();
        using var cache = new ReadinessCache();
        var platform = Options.Create(new IdentityPlatformOptions { RequireKeyRing = true });
        using var service = new SecretHealthMonitor(store, ring, platform, cache);
        await service.StartAsync(default);
        await service.StopAsync(default);
        Assert.False(service.IsHealthy);
        Assert.False(ring.IsHealthy);
        Assert.Equal(1, cache.Generation);
    }

    [Fact]
    public async Task VaultTransport_HandlesRetriesButPreservesCallerCancellation()
    {
        var client = Substitute.For<SecretClient>();
        client.GetSecretAsync("read", null, Arg.Any<CancellationToken>()).Throws(new HttpRequestException());
        client.SetSecretAsync("write", "data", Arg.Any<CancellationToken>()).Throws(new AggregateException(new HttpRequestException()));
        client.GetPropertiesOfSecretVersionsAsync("health", Arg.Any<CancellationToken>()).Throws(new TaskCanceledException());
        var vault = new AzureKeyVaultSecretStore(client, "health");
        Assert.True((await vault.GetSecretAsync("read", default)).IsError);
        Assert.True((await vault.SetSecretAsync("write", "data", default)).IsError);
        Assert.False(await vault.IsHealthyAsync(default));
        await Assert.ThrowsAsync<TaskCanceledException>(() => vault.IsHealthyAsync(new CancellationToken(true)));
    }

    [Fact]
    public async Task KeyMaterialAndServiceCredentials_LoadValidateAndRotateIndependently()
    {
        var store = CreateLocalStore(out var options);
        var rsaPem = SecretStoreKeyMaterialProvider.GenerateRsaPem();
        var aesKey = SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64();

        await store.SetSecretAsync(
            $"{SecretStoreKeyMaterialProvider.SigningKeyPrefix}{options.ActiveSigningKeyId}",
            rsaPem,
            CancellationToken.None);
        await store.SetSecretAsync(
            $"{SecretStoreKeyMaterialProvider.SigningKeyPrefix}bad-rsa",
            "not-a-pem",
            CancellationToken.None);
        await store.SetSecretAsync(
            $"{SecretStoreKeyMaterialProvider.EncryptionKeyPrefix}{options.ActiveEncryptionKeyId}",
            aesKey,
            CancellationToken.None);
        await store.SetSecretAsync(
            $"{SecretStoreKeyMaterialProvider.EncryptionKeyPrefix}short-aes",
            Convert.ToBase64String(new byte[16]),
            CancellationToken.None);
        await store.SetSecretAsync(
            $"{SecretStoreKeyMaterialProvider.EncryptionKeyPrefix}bad-b64",
            "%%%not-base64%%%",
            CancellationToken.None);

        var keyProvider = new SecretStoreKeyMaterialProvider(store);
        var loadedRsa = await keyProvider.LoadSigningKeyAsync(options.ActiveSigningKeyId, CancellationToken.None);
        var loadedAes = await keyProvider.LoadEncryptionKeyAsync(options.ActiveEncryptionKeyId, CancellationToken.None);

        Assert.False(loadedRsa.IsError);
        Assert.Equal(options.ActiveSigningKeyId, loadedRsa.Value.KeyId);
        Assert.False(loadedAes.IsError);
        Assert.Equal(options.ActiveEncryptionKeyId, loadedAes.Value.KeyId);
        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalidCode,
            (await keyProvider.LoadSigningKeyAsync("bad-rsa", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyIdRequiredCode,
            (await keyProvider.LoadSigningKeyAsync(" ", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalidCode,
            (await keyProvider.LoadEncryptionKeyAsync("short-aes", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalidCode,
            (await keyProvider.LoadEncryptionKeyAsync("bad-b64", CancellationToken.None)).FirstError.Code);
        Assert.Equal(Errors.KeyCustody.KeyIdRequiredCode,
            (await keyProvider.LoadEncryptionKeyAsync(" ", CancellationToken.None)).FirstError.Code);

        var credProvider = new ServiceCredentialProvider(store);
        await credProvider.RotateCredentialAsync(
            ServiceCredentialPurpose.CodeRedemption, "retail-web", "cred-r1", CancellationToken.None);
        await credProvider.RotateCredentialAsync(
            ServiceCredentialPurpose.EventDelivery, "retail", "cred-e1", CancellationToken.None);
        await credProvider.RotateCredentialAsync(
            ServiceCredentialPurpose.StatusQuery, "retail", "cred-s1", CancellationToken.None);

        // Rotating status query credential does not affect code redemption or event delivery.
        await credProvider.RotateCredentialAsync(
            ServiceCredentialPurpose.StatusQuery, "retail", "cred-s2", CancellationToken.None);

        Assert.Equal("cred-r1",
            (await credProvider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "retail-web", CancellationToken.None)).Value);
        Assert.Equal("cred-e1",
            (await credProvider.GetCredentialAsync(ServiceCredentialPurpose.EventDelivery, "retail", CancellationToken.None)).Value);
        Assert.Equal("cred-s2",
            (await credProvider.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", CancellationToken.None)).Value);
        var missingCred = await credProvider.GetCredentialAsync(
            ServiceCredentialPurpose.StatusQuery,
            "garage",
            CancellationToken.None);
        Assert.Equal(Errors.KeyCustody.CredentialNotFoundCode, missingCred.FirstError.Code);
        var invalidScope = await credProvider.GetCredentialAsync(
            ServiceCredentialPurpose.StatusQuery,
            " ",
            CancellationToken.None);
        Assert.Equal(Errors.KeyCustody.CredentialScopeRequiredCode, invalidScope.FirstError.Code);
    }

    [Fact]
    public async Task SecretStoreXmlProtection_SupportsMasterKeyRotationAndRejectsTampering()
    {
        var store = CreateLocalStore(out var options);
        await store.SetSecretAsync(
            $"{SecretStoreXmlEncryptor.MasterKeyPrefix}dp-unit-v1",
            SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64(),
            CancellationToken.None);
        await store.SetSecretAsync(
            $"{SecretStoreXmlEncryptor.MasterKeyPrefix}dp-unit-v2",
            SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64(),
            CancellationToken.None);

        var monitor = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
        monitor.CurrentValue.Returns(options);
        var probe = new KeyRingHealthProbe(store, monitor, TimeProvider.System);
        Assert.False(probe.IsHealthy);

        var services = new ServiceCollection();
        services.AddSingleton<ISecretStore>(store);
        services.AddSingleton(Options.Create(options));
        services.AddSingleton(probe);
        using var sp = services.BuildServiceProvider();

        var encryptor = new SecretStoreXmlEncryptor(store, monitor);
        var decryptor = new SecretStoreXmlDecryptor(sp);
        var plaintext = new XElement("key", new XElement("masterKey", "super-secret-ring-material"));

        // Encrypt under v1.
        var encryptedV1 = encryptor.Encrypt(plaintext);
        Assert.False(probe.IsHealthy);
        Assert.Equal("dp-unit-v1", encryptedV1.EncryptedElement.Attribute("keyId")?.Value);
        Assert.DoesNotContain("super-secret-ring-material", encryptedV1.EncryptedElement.ToString(), StringComparison.Ordinal);

        // Rotate active master key to v2: old v1 envelope still decrypts, new envelope uses v2.
        monitor.CurrentValue.Returns(new SecretStoreOptions { ActiveDataProtectionKeyId = "dp-unit-v2" });
        var decryptedV1AfterRotation = decryptor.Decrypt(encryptedV1.EncryptedElement);
        Assert.Equal(plaintext.ToString(), decryptedV1AfterRotation.ToString());

        var encryptedV2 = encryptor.Encrypt(plaintext);
        Assert.Equal("dp-unit-v2", encryptedV2.EncryptedElement.Attribute("keyId")?.Value);
        Assert.Equal(plaintext.ToString(), decryptor.Decrypt(encryptedV2.EncryptedElement).ToString());

        // Swapping keyId attribute breaks AAD authentication.
        var swappedKeyId = new XElement(encryptedV1.EncryptedElement);
        swappedKeyId.SetAttributeValue("keyId", "dp-unit-v2");
        Assert.ThrowsAny<CryptographicException>(() => decryptor.Decrypt(swappedKeyId));

        // Tampering with ciphertext fails authenticated decryption.
        var tampered = new XElement(encryptedV1.EncryptedElement);
        tampered.Element("ciphertext")!.Value = Convert.ToBase64String(new byte[32]);
        Assert.ThrowsAny<CryptographicException>(() => decryptor.Decrypt(tampered));

        probe.MarkUnhealthy();
        Assert.False(probe.IsHealthy);
    }

    [Fact]
    public void ConnectionStringPolicy_AppliesBoundedPoolsAndAutoPrepare()
    {
        var options = new IdentityPlatformOptions
        {
            HostDbPoolMaxSize = 20,
            WorkerDbPoolMaxSize = 4,
        };

        var hostCs = ConnectionStringPolicy.ApplyRuntimeBounds(
            "Host=localhost;Database=id;Username=host;Password=pw",
            DatabaseRoleKind.HostRuntime,
            options);
        var workerCs = ConnectionStringPolicy.ApplyRuntimeBounds(
            "Host=localhost;Database=id;Username=worker;Password=pw",
            DatabaseRoleKind.WorkerRuntime,
            options);

        var hostBuilder = new Npgsql.NpgsqlConnectionStringBuilder(hostCs);
        var workerBuilder = new Npgsql.NpgsqlConnectionStringBuilder(workerCs);

        Assert.Equal(20, hostBuilder.MaxPoolSize);
        Assert.Equal(4, workerBuilder.MaxPoolSize);
        Assert.Equal(Npgsql.SslMode.VerifyFull, hostBuilder.SslMode);
        Assert.Equal(ConnectionStringPolicy.DefaultMaxAutoPrepare, hostBuilder.MaxAutoPrepare);
        Assert.Equal(0, workerBuilder.MaxAutoPrepare);
        Assert.Equal(ConnectionStringPolicy.DefaultAutoPrepareMinUsages, hostBuilder.AutoPrepareMinUsages);
        Assert.Equal(ConnectionStringPolicy.DefaultKeepaliveSeconds, hostBuilder.KeepAlive);
        Assert.False(hostBuilder.IncludeErrorDetail);
    }

    [Fact]
    public void IdentityJsonContext_RoundTripsPayloadTypes()
    {
        var payload = new LivenessPayload("live", "host", DateTimeOffset.UnixEpoch);
        var json = JsonSerializer.Serialize(payload, IdentityJsonContext.Default.LivenessPayload);
        var back = JsonSerializer.Deserialize(json, IdentityJsonContext.Default.LivenessPayload);

        Assert.Equal(payload, back);
    }
}
