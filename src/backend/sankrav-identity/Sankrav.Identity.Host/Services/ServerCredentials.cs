using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Services;

public sealed class ServerCredentials(
    SecretStoreKeyMaterialProvider provider,
    IOptions<SecretStoreOptions> secrets,
    IOptionsMonitorCache<OpenIddictServerOptions> cache,
    KeyMaterialHealthProbe health)
{
    private sealed record Material(List<SigningCredentials> Signing, EncryptingCredentials Encryption);
    private volatile Material? _current;

    public async Task LoadAsync(CancellationToken token)
    {
        if (health.IsHealthy)
        {
            return;
        }

        var settings = secrets.Value;
        var keys = new List<SigningCredentials>();
        foreach (var id in settings.ValidationSigningKeyIds.Prepend(settings.ActiveSigningKeyId).Distinct(StringComparer.Ordinal))
        {
            var key = await provider.LoadSigningKeyAsync(id, token);
            if (key.IsError)
            {
                health.MarkUnhealthy();
                return;
            }

            keys.Add(new SigningCredentials(key.Value, SecurityAlgorithms.RsaSha256));
        }

        var encryption = await provider.LoadEncryptionKeyAsync(settings.ActiveEncryptionKeyId, token);
        if (encryption.IsError)
        {
            health.MarkUnhealthy();
            return;
        }

        _current = new Material(keys, new EncryptingCredentials(
            encryption.Value,
            SecurityAlgorithms.Aes256KW,
            SecurityAlgorithms.Aes256CbcHmacSha512));
        cache.Clear();
        health.MarkHealthy();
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
