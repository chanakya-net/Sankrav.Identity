using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Services;

public sealed class ServerCredentials(
    SecretStoreKeyMaterialProvider provider,
    IOptionsMonitor<SecretStoreOptions> secrets,
    IOptionsMonitorCache<OpenIddictServerOptions> cache,
    KeyMaterialHealthProbe health) : IDisposable
{
    private readonly SemaphoreSlim _reload = new(1, 1);
    private sealed record Material(List<SigningCredentials> Signing, EncryptingCredentials Encryption);
    private volatile Material? _current;

    public async Task LoadAsync(CancellationToken token)
    {
        await _reload.WaitAsync(token);
        try
        {
            var next = await ReadMaterialAsync(token);
            if (next.IsError)
            {
                if (next.FirstError.Code == Errors.Platform.SecretStoreUnavailableCode)
                {
                    // Drain this replica, retaining the last complete set for requests already in flight.
                    health.MarkUnhealthy();
                }
                else
                {
                    Withdraw();
                }

                return;
            }

            _current = next.Value;
            cache.Clear();
            health.MarkHealthy();
        }
        catch (Exception ex) when (SecretTransport.IsUnavailable(ex, token))
        {
            health.MarkUnhealthy();
        }
        catch (OptionsValidationException)
        {
            Withdraw();
        }
        finally
        {
            _reload.Release();
        }
    }

    public void Dispose() => _reload.Dispose();

    private void Withdraw()
    {
        health.MarkUnhealthy();
        _current = null;
        cache.Clear();
    }

    private async Task<ErrorOr<Material>> ReadMaterialAsync(CancellationToken token)
    {
        var settings = secrets.CurrentValue;
        var ids = settings.ValidationSigningKeyIds.Prepend(settings.ActiveSigningKeyId)
            .Select(id => id?.Trim()).Distinct(StringComparer.Ordinal);
        var keys = new List<SigningCredentials>();
        foreach (var id in ids)
        {
            if (string.IsNullOrEmpty(id))
            {
                return Errors.KeyCustody.KeyIdRequired;
            }

            var key = await provider.LoadSigningKeyAsync(id, token);
            if (key.IsError)
            {
                return key.Errors;
            }

            keys.Add(new SigningCredentials(key.Value, SecurityAlgorithms.RsaSha256));
        }

        var encryption = await provider.LoadEncryptionKeyAsync(settings.ActiveEncryptionKeyId, token);
        if (encryption.IsError)
        {
            return encryption.Errors;
        }

        return new Material(keys, new EncryptingCredentials(
            encryption.Value,
            SecurityAlgorithms.Aes256KW,
            SecurityAlgorithms.Aes256CbcHmacSha512));
    }

    public void Configure(OpenIddictServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var material = _current ?? throw new InvalidOperationException("Server credentials unavailable.");
        options.ConfigurationEndpointUris.Clear();
        foreach (var key in material.Signing)
        {
            options.SigningCredentials.Add(key);
        }

        options.EncryptionCredentials.Add(material.Encryption);
    }
}
