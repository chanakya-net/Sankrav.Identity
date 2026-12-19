using System.Security.Cryptography;
using ErrorOr;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.ValueObjects;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class SecretStoreKeyMaterialProvider(ISecretStore secretStore)
{
    public const string SigningKeyPrefix = "identity--signing-key--";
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
