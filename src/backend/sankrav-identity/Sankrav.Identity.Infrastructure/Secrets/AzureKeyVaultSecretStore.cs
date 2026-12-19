using Azure;
using Azure.Security.KeyVault.Secrets;
using ErrorOr;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class AzureKeyVaultSecretStore(SecretClient client, string healthProbeSecretName) : ISecretStore
{
    private readonly SecretClient _client = client ?? throw new ArgumentNullException(nameof(client));
    private readonly string _healthProbeSecretName = string.IsNullOrWhiteSpace(healthProbeSecretName)
        ? "identity--data-protection-master-key"
        : healthProbeSecretName;

    public async Task<ErrorOr<string>> GetSecretAsync(string secretName, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        try
        {
            var response = await _client.GetSecretAsync(secretName.Trim(), cancellationToken: cancellationToken);
            var value = response.Value?.Value;
            return string.IsNullOrEmpty(value) ? Errors.KeyCustody.KeyNotFound : value;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return Errors.KeyCustody.KeyNotFound;
        }
        catch (Exception ex) when (ex is RequestFailedException or Azure.Identity.AuthenticationFailedException)
        {
            return Errors.Platform.SecretStoreUnavailable;
        }
    }

    public async Task<ErrorOr<Success>> SetSecretAsync(
        string secretName,
        string value,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        if (string.IsNullOrEmpty(value))
        {
            return Errors.KeyCustody.KeyMaterialInvalid;
        }

        try
        {
            await _client.SetSecretAsync(secretName.Trim(), value, cancellationToken);
            return Result.Success;
        }
        catch (Exception ex) when (ex is RequestFailedException or Azure.Identity.AuthenticationFailedException)
        {
            return Errors.Platform.SecretStoreUnavailable;
        }
    }

    public async Task<bool> SecretExistsAsync(string secretName, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return false;
        }

        try
        {
            // Metadata-only check avoids transferring raw key material during readiness probes.
            await foreach (var version in _client.GetPropertiesOfSecretVersionsAsync(
                secretName.Trim(),
                cancellationToken))
            {
                if (version.Enabled == true)
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception ex) when (ex is RequestFailedException or Azure.Identity.AuthenticationFailedException)
        {
            return false;
        }
    }

    public Task<bool> IsHealthyAsync(CancellationToken cancellationToken) =>
        SecretExistsAsync(_healthProbeSecretName, cancellationToken);
}
