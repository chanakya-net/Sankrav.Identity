using System.Security.Cryptography;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Secrets;

/// <summary>Opens signing keys that stay inside Key Vault: signatures are made by the vault, only public parts are readable.</summary>
public sealed class KeyVaultSigningKeys(KeyClient client)
{
    private const int MinimumKeyBits = 2048;
    private const int MaxPinnedClients = 16;
    private readonly Lock _gate = new();
    private readonly Dictionary<(string Name, string Version), CryptographyClient> _pinned = [];

    public static KeyVaultSigningKeys Create(string vaultUri) =>
        new(new KeyClient(new Uri(vaultUri, UriKind.Absolute), new DefaultAzureCredential(), CreateClientOptions()));

    public async Task<ErrorOr<RSA>> LoadAsync(string keyId, CancellationToken cancellationToken)
    {
        try
        {
            IdentityTelemetry.VaultReads.Add(1, new KeyValuePair<string, object?>("operation", "signing_key"));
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

            // Always validate the latest key above. Only reuse the SDK client for that exact vault, key and version.
            if (string.IsNullOrWhiteSpace(key.Properties.Version))
            {
                return Errors.KeyCustody.KeyMaterialInvalid;
            }

            var identity = (key.Name, key.Properties.Version);
            CryptographyClient? pinned;
            lock (_gate)
            {
                _pinned.TryGetValue(identity, out pinned);
            }

            if (pinned is not null)
            {
                return await pinned.CreateRSAAsync(cancellationToken);
            }

            // CreateRSAAsync fetches public material on first use. Share initialized clients, never disposable RSA handles.
            var cryptography = client.GetCryptographyClient(key.Name, key.Properties.Version);
            var rsa = await cryptography.CreateRSAAsync(cancellationToken);
            lock (_gate)
            {
                if (_pinned.Count >= MaxPinnedClients)
                {
                    _pinned.Clear();
                }

                _pinned[identity] = cryptography;
            }

            return rsa;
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
