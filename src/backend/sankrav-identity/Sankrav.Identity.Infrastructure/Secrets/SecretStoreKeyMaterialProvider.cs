using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ErrorOr;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.ValueObjects;

namespace Sankrav.Identity.Infrastructure.Secrets;

/// <summary>
/// Loads key material. With <paramref name="vaultKeys"/> the private signing keys never leave Key Vault;
/// without it (local file store) they are read from the secret store.
/// </summary>
public sealed class SecretStoreKeyMaterialProvider(ISecretStore secretStore, KeyVaultSigningKeys? vaultKeys = null)
{
    public const string SigningKeyPrefix = "identity--signing-key--";
    public const string EventSigningKeyPrefix = "identity--event-key--";
    public const string EncryptionKeyPrefix = "identity--encryption-key--";

    public async Task<ErrorOr<RsaSecurityKey>> LoadSigningKeyAsync(
        string keyId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedKeyId = keyId.Trim();
        if (vaultKeys is not null)
        {
            var vaultKey = await vaultKeys.LoadAsync(normalizedKeyId, cancellationToken);
            return vaultKey.IsError
                ? vaultKey.Errors
                : new RsaSecurityKey(vaultKey.Value) { KeyId = normalizedKeyId };
        }

        var secretResult = await secretStore.GetSecretAsync(
            $"{SigningKeyPrefix}{normalizedKeyId}",
            cancellationToken);
        if (secretResult.IsError)
        {
            return secretResult.Errors;
        }

        using var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(secretResult.Value);
            if (rsa.KeySize < 2048)
            {
                return Errors.KeyCustody.KeyMaterialInvalid;
            }

            return new RsaSecurityKey(rsa.ExportParameters(includePrivateParameters: true))
            {
                KeyId = normalizedKeyId,
            };
        }
        catch (CryptographicException)
        {
            return Errors.KeyCustody.KeyMaterialInvalid;
        }
        catch (ArgumentException)
        {
            return Errors.KeyCustody.KeyMaterialInvalid;
        }
    }

    public async Task<ErrorOr<SymmetricSecurityKey>> LoadEncryptionKeyAsync(
        string keyId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedKeyId = keyId.Trim();
        var secretResult = await secretStore.GetSecretAsync(
            $"{EncryptionKeyPrefix}{normalizedKeyId}",
            cancellationToken);
        if (secretResult.IsError)
        {
            return secretResult.Errors;
        }

        try
        {
            var bytes = Convert.FromBase64String(secretResult.Value);
            if (bytes.Length != 32)
            {
                return Errors.KeyCustody.KeyMaterialInvalid;
            }

            return new SymmetricSecurityKey(bytes) { KeyId = normalizedKeyId };
        }
        catch (FormatException)
        {
            return Errors.KeyCustody.KeyMaterialInvalid;
        }
    }

    public static string GenerateRsaPem()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportPkcs8PrivateKeyPem();
    }

    public static (string PrivateKeyDerBase64, string PublicJwkJson) GenerateEventSigningKeyPair(string keyId)
    {
        using var rsa = RSA.Create(2048);
        var der = Convert.ToBase64String(rsa.ExportPkcs8PrivateKey());
        var jwk = BuildPublicJwkJson(keyId, rsa);
        return (der, jwk);
    }

    public static string BuildPublicJwkJson(string keyId, RSA rsa)
    {
        ArgumentNullException.ThrowIfNull(rsa);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("kty", "RSA");
            writer.WriteString("use", "sig");
            writer.WriteString("alg", "RS256");
            writer.WriteString("kid", keyId);
            writer.WriteString("n", Base64UrlEncoder.Encode(parameters.Modulus!));
            writer.WriteString("e", Base64UrlEncoder.Encode(parameters.Exponent!));
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    public async Task<ErrorOr<RSA>> LoadEventSigningRsaAsync(
        string keyId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedKeyId = keyId.Trim();
        if (vaultKeys is not null)
        {
            return await vaultKeys.LoadAsync(normalizedKeyId, cancellationToken);
        }

        var secretResult = await secretStore.GetSecretAsync(
            $"{EventSigningKeyPrefix}{normalizedKeyId}",
            cancellationToken);
        if (secretResult.IsError)
        {
            return secretResult.Errors;
        }

        var rsa = RSA.Create();
        try
        {
            var raw = secretResult.Value.Trim();
            if (raw.StartsWith("-----BEGIN ", StringComparison.Ordinal))
            {
                rsa.ImportFromPem(raw);
            }
            else
            {
                rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(raw), out _);
            }

            if (rsa.KeySize < 2048)
            {
                rsa.Dispose();
                return Errors.KeyCustody.KeyMaterialInvalid;
            }

            return rsa;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            rsa.Dispose();
            return Errors.KeyCustody.KeyMaterialInvalid;
        }
    }

    public static string GenerateSymmetricKeyBase64() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
}

public sealed class ServiceCredentialProvider(ISecretStore secretStore) : IServiceCredentialProvider
{
    private long _rotationVersion;
    public long RotationVersion => Interlocked.Read(ref _rotationVersion);

    public async Task<ErrorOr<string>> GetCredentialAsync(
        ServiceCredentialPurpose purpose,
        string scope,
        CancellationToken cancellationToken)
    {
        var descriptor = ServiceCredentialDescriptor.Create(purpose, scope);
        if (descriptor.IsError)
        {
            return descriptor.Errors;
        }

        var secret = await secretStore.GetSecretAsync(descriptor.Value.SecretName, cancellationToken);
        if (secret.IsError && secret.FirstError.Code == Errors.KeyCustody.KeyNotFoundCode)
        {
            return Errors.KeyCustody.CredentialNotFound;
        }

        return secret;
    }

    public async Task<ErrorOr<Success>> RotateCredentialAsync(
        ServiceCredentialPurpose purpose,
        string scope,
        string newSecretValue,
        CancellationToken cancellationToken)
    {
        var descriptor = ServiceCredentialDescriptor.Create(purpose, scope);
        if (descriptor.IsError)
        {
            return descriptor.Errors;
        }

        var result = await secretStore.SetSecretAsync(
            descriptor.Value.SecretName,
            newSecretValue,
            cancellationToken);
        if (!result.IsError)
        {
            Interlocked.Increment(ref _rotationVersion);
        }

        return result;
    }
}
