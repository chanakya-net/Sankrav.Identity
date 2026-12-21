using System.Security.Cryptography;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Secrets;

/// <summary>Opens signing keys that stay inside Key Vault: signatures are made by the vault, only public parts are readable.</summary>
public sealed class KeyVaultSigningKeys(KeyClient client)
{
    private const int MinimumKeyBits = 2048;

    public static KeyVaultSigningKeys Create(string vaultUri) =>
        new(new KeyClient(new Uri(vaultUri, UriKind.Absolute), new DefaultAzureCredential(), CreateClientOptions()));

    public async Task<ErrorOr<RSA>> LoadAsync(string keyId, CancellationToken cancellationToken)
    {
        try
        {
            var response = await client.GetKeyAsync(keyId, cancellationToken: cancellationToken);
            var key = response.Value;
            if (key.Properties.Enabled == false)
            {
                return Errors.KeyCustody.KeyNotFound;
            }

            var isRsa = key.KeyType == KeyType.Rsa || key.KeyType == KeyType.RsaHsm;
            if (!isRsa || key.Key.N.Length * 8 < MinimumKeyBits)
            {
                return Errors.KeyCustody.KeyMaterialInvalid;
            }

            // Pinning the version keeps the published public key and later signatures on the same key pair.
            var cryptography = client.GetCryptographyClient(key.Name, key.Properties.Version);
            return await cryptography.CreateRSAAsync(cancellationToken);
        }
        catch (Exception ex) when (SecretTransport.IsUnavailable(ex, cancellationToken))
        {
            return Errors.Platform.SecretStoreUnavailable;
        }
        catch (Exception ex) when (SecretTransport.IsVaultFailure(ex))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretTransport.PermanentFailure(ex);
        }
    }

    private static KeyClientOptions CreateClientOptions()
    {
        var options = new KeyClientOptions();
        options.Retry.NetworkTimeout = TimeSpan.FromSeconds(4);
        options.Retry.MaxRetries = 1;
        options.Retry.Delay = TimeSpan.FromMilliseconds(200);
        options.Retry.MaxDelay = TimeSpan.FromSeconds(1);
        options.Retry.Mode = RetryMode.Exponential;
        return options;
    }
}
