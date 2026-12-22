using System.Security.Cryptography;
using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class KeyVaultSigningKeysTests
{
    private const string KeyId = "kid-vault-1";
    private static readonly Uri VaultUri = new("https://kv-unit.vault.azure.net/");

    private readonly KeyClient _client = Substitute.For<KeyClient>();
    private readonly ISecretStore _secrets = Substitute.For<ISecretStore>();

    private SecretStoreKeyMaterialProvider CreateSut() => new(_secrets, new KeyVaultSigningKeys(_client));

    private void AddKey(Azure.Security.KeyVault.Keys.JsonWebKey material, bool enabled = true)
    {
        var properties = KeyModelFactory.KeyProperties(name: KeyId, vaultUri: VaultUri, version: "v1");
        properties.Enabled = enabled;
        _client.GetKeyAsync(KeyId, cancellationToken: Arg.Any<CancellationToken>())
            .Returns(Response.FromValue(KeyModelFactory.KeyVaultKey(properties, material), Substitute.For<Response>()));
        _client.GetCryptographyClient(KeyId, "v1").Returns(new CryptographyClient(material));
    }

    [Fact]
    public async Task TokenSignedThroughTheVault_VerifiesWithThePublishedPublicKey()
    {
        using var pair = RSA.Create(2048);
        AddKey(new Azure.Security.KeyVault.Keys.JsonWebKey(pair, includePrivateParameters: true));

        var loaded = await CreateSut().LoadSigningKeyAsync($" {KeyId} ", CancellationToken.None);

        Assert.False(loaded.IsError);
        Assert.Equal(KeyId, loaded.Value.KeyId);
        Assert.Equal(pair.ExportParameters(false).Modulus, loaded.Value.Rsa.ExportParameters(false).Modulus);
        var handler = new JsonWebTokenHandler();
        var token = handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://issuer.test",
            Audience = "client",
            SigningCredentials = new SigningCredentials(loaded.Value, SecurityAlgorithms.RsaSha256),
        });
        var result = await handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "https://issuer.test",
            ValidAudience = "client",
            IssuerSigningKey = new RsaSecurityKey(pair.ExportParameters(false)) { KeyId = KeyId },
        });
        Assert.True(result.IsValid, result.Exception?.Message);
        await _secrets.DidNotReceiveWithAnyArgs().GetSecretAsync(default!, default);
    }

    [Fact]
    public async Task LogoutTokenSignedThroughTheVault_VerifiesWithThePublishedPublicKey()
    {
        using var pair = RSA.Create(2048);
        AddKey(new Azure.Security.KeyVault.Keys.JsonWebKey(pair, includePrivateParameters: true));

        var loaded = await CreateSut().LoadEventSigningRsaAsync(KeyId, CancellationToken.None);

        using var material = new EventSigningMaterial(KeyId, loaded.Value);
        var parts = EventEnvelopeSigner.SignLogoutToken(LogoutRequest(), material).Value.Split('.');
        Assert.True(pair.VerifyData(
            System.Text.Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"),
            Base64UrlEncoder.DecodeBytes(parts[2]),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1));
    }

    [Theory]
    [InlineData(403, Errors.KeyCustody.VaultAccessDeniedCode)]
    [InlineData(404, Errors.KeyCustody.KeyNotFoundCode)]
    [InlineData(400, Errors.KeyCustody.KeyMaterialInvalidCode)]
    [InlineData(503, Errors.Platform.SecretStoreUnavailableCode)]
    public async Task VaultFailures_KeepTheSameErrorsAsSecretReads(int status, string code)
    {
        _client.GetKeyAsync(KeyId, cancellationToken: Arg.Any<CancellationToken>())
            .ThrowsAsync(new RequestFailedException(status, "fixture"));

        Assert.Equal(code, (await CreateSut().LoadSigningKeyAsync(KeyId, CancellationToken.None)).FirstError.Code);
        Assert.Equal(code, (await CreateSut().LoadEventSigningRsaAsync(KeyId, CancellationToken.None)).FirstError.Code);
    }

    [Fact]
    public async Task DisabledWeakOrNonRsaKeys_AreRefused()
    {
        using var strong = RSA.Create(2048);
        AddKey(new Azure.Security.KeyVault.Keys.JsonWebKey(strong), enabled: false);
        Assert.Equal(Errors.KeyCustody.KeyNotFoundCode, await LoadErrorAsync());

        using var weak = RSA.Create(1024);
        AddKey(new Azure.Security.KeyVault.Keys.JsonWebKey(weak));
        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalidCode, await LoadErrorAsync());

        using var curve = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AddKey(new Azure.Security.KeyVault.Keys.JsonWebKey(curve));
        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalidCode, await LoadErrorAsync());
    }

    [Fact]
    public void VaultOutageWhileSigning_ReturnsARetryableError()
    {
        foreach (var failure in new Exception[]
        {
            new RequestFailedException(503, "outage"),
            new RequestFailedException(403, "denied"),
            new HttpRequestException("network"),
        })
        {
            using var unreachable = new FailingRsa(failure);
            using var material = new EventSigningMaterial(KeyId, unreachable);
            var signed = EventEnvelopeSigner.SignLogoutToken(LogoutRequest(), material);
            Assert.Equal(Errors.Events.SigningKeyUnavailableCode, signed.FirstError.Code);
        }
    }

    [Fact]
    public void EntraDatabaseLogin_RefusesAStoredPassword()
    {
        var builder = new NpgsqlDataSourceBuilder("Host=127.0.0.1;Username=app;Password=stored");
        EntraDatabaseLogin.Enable(builder, Substitute.For<TokenCredential>());

        Assert.Throws<NotSupportedException>(() => builder.Build());
    }

    private async Task<string> LoadErrorAsync() =>
        (await CreateSut().LoadSigningKeyAsync(KeyId, CancellationToken.None)).FirstError.Code;

    private static LogoutTokenSignRequest LogoutRequest() =>
        new("https://issuer.test", "client", "session", null, "jti", DateTimeOffset.UtcNow, 60);

    private sealed class FailingRsa(Exception failure) : RSA
    {
        public override int KeySize => 2048;

        public override RSAParameters ExportParameters(bool includePrivateParameters) => throw new NotSupportedException();

        public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

        public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) => throw failure;
    }
}
