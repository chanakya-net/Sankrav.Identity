using Azure;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using ErrorOr;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class AzureKeyVaultSecretStore(SecretClient client, string healthProbeSecretName,
    SecretClient? products = null) : ISecretStore
{
    public static AzureKeyVaultSecretStore Create(string vaultUri, string healthProbeSecretName, string? productVaultUri = null) =>
        new(
            new SecretClient(
                new Uri(vaultUri, UriKind.Absolute),
                new DefaultAzureCredential(),
                CreateClientOptions()),
            healthProbeSecretName,
            productVaultUri == null ? null : new SecretClient(
                new Uri(productVaultUri, UriKind.Absolute), new DefaultAzureCredential(), CreateClientOptions()));

    private SecretClient Reader(string name) =>
        products is not null && name.Split("--", 3) is ["identity",
            "product-invitation" or "code-redemption" or "status-query" or "product-signal" or "event-delivery", _]
            ? products : _client;

    public static SecretClientOptions CreateClientOptions()
    {
        var options = new SecretClientOptions();
        options.Retry.NetworkTimeout = TimeSpan.FromSeconds(4);
        options.Retry.MaxRetries = 1;
        options.Retry.Delay = TimeSpan.FromMilliseconds(200);
        options.Retry.MaxDelay = TimeSpan.FromSeconds(1);
        options.Retry.Mode = RetryMode.Exponential;
        return options;
    }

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
        secretName = secretName.Trim();

        try
        {
            IdentityTelemetry.VaultReads.Add(1, new KeyValuePair<string, object?>("operation", "secret"));
            var response = await Reader(secretName).GetSecretAsync(secretName, cancellationToken: cancellationToken);
            var value = response.Value?.Value;
            return string.IsNullOrEmpty(value) ? Errors.KeyCustody.KeyNotFound : value;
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

    public async Task<bool> SecretExistsAsync(string secretName, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return false;
        }
        secretName = secretName.Trim();

        try
        {
            // Metadata-only check avoids transferring raw key material during readiness probes.
            IdentityTelemetry.VaultReads.Add(1, new KeyValuePair<string, object?>("operation", "secret_versions"));
            await foreach (var version in Reader(secretName).GetPropertiesOfSecretVersionsAsync(
                secretName,
                cancellationToken))
            {
                if (version.Enabled == true)
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception ex) when (SecretTransport.IsVaultFailure(ex)
            || SecretTransport.IsUnavailable(ex, cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return false;
        }
    }

    public Task<bool> IsHealthyAsync(CancellationToken cancellationToken) =>
        SecretExistsAsync(_healthProbeSecretName, cancellationToken);
}

public static class SecretTransport
{
    public static bool IsUnavailable(Exception exception, CancellationToken caller) =>
        !caller.IsCancellationRequested && exception switch
        {
            RequestFailedException request => request.Status is 0 or 408 or 429 or >= 500,
            AggregateException aggregate => aggregate.Flatten().InnerExceptions is { Count: > 0 } causes
                && causes.All(inner => IsUnavailable(inner, caller)),
            _ => exception is Azure.Identity.AuthenticationFailedException or HttpRequestException
                or OperationCanceledException or TimeoutException or IOException,
        };

    internal static bool IsVaultFailure(Exception exception)
    {
        if (exception is not AggregateException aggregate)
        {
            return exception is RequestFailedException;
        }

        var causes = aggregate.Flatten().InnerExceptions;
        return causes.Count > 0 && causes.All(error =>
            error is RequestFailedException || IsUnavailable(error, CancellationToken.None));
    }

    internal static Error PermanentFailure(Exception exception)
    {
        IEnumerable<Exception> causes = exception is AggregateException aggregate ? aggregate.Flatten().InnerExceptions : [exception];
        var failure = Errors.KeyCustody.KeyMaterialInvalid;
        foreach (var request in causes.OfType<RequestFailedException>())
        {
            // Access loss must withdraw credentials even if earlier attempts timed out or returned 404.
            if (request.Status is 401 or 403)
            {
                return Errors.KeyCustody.VaultAccessDenied;
            }

            if (request.Status == 404)
            {
                failure = Errors.KeyCustody.KeyNotFound;
            }
        }

        return failure;
    }
}
