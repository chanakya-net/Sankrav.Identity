using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ErrorOr;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Services;

public sealed class ServerCredentials(
    SecretStoreKeyMaterialProvider provider,
    IOptionsMonitor<SecretStoreOptions> secrets,
    IOptionsMonitorCache<OpenIddictServerOptions> cache,
    KeyMaterialHealthProbe health,
    SigningKeyManager? keyManager = null,
    CachedDiscoveryDocumentService? discovery = null) : IDisposable
{
    private readonly SemaphoreSlim _reload = new(1, 1);

    private sealed record Material(
        List<SigningCredentials> Signing,
        EncryptingCredentials Encryption,
        byte[] JwksBytes,
        string ActiveKeyId);

    private volatile Material? _current;
    private volatile bool _needsFastRetry;
    private SigningRegistrySnapshot? _registry;

    public string? ActiveSigningKeyId => _current?.ActiveKeyId;
    public bool NeedsFastRetry => _needsFastRetry;

    public bool TryGetJwksBytes(out ReadOnlyMemory<byte> bytes)
    {
        var current = _current;
        if (current is null)
        {
            bytes = ReadOnlyMemory<byte>.Empty;
            return false;
        }

        bytes = current.JwksBytes;
        return true;
    }

    public Task LoadAsync(CancellationToken token) => RefreshAsync(CredentialCheck.Full, token);

    internal async Task RefreshAsync(CredentialCheck check, CancellationToken token)
    {
        await _reload.WaitAsync(token);
        try
        {
            if (keyManager is not null)
            {
                await LoadManagedAsync(check, token);
                return;
            }

            var next = await ReadStandaloneMaterialAsync(token);
            if (next.IsError)
            {
                if (next.FirstError.Code == Errors.Platform.SecretStoreUnavailableCode)
                {
                    _needsFastRetry = true;
                    health.MarkUnhealthy();
                }
                else
                {
                    Withdraw();
                }

                return;
            }

            _current = next.Value;
            _needsFastRetry = false;
            cache.Clear();
            discovery?.Invalidate();
            health.MarkHealthy();
        }
        catch (Exception ex) when (SecretTransport.IsUnavailable(ex, token))
        {
            _needsFastRetry = true;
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

    private async Task LoadManagedAsync(CredentialCheck check, CancellationToken token)
    {
        // Serialize the registry read with publication, including direct admin changes.
        var registry = await keyManager!.ReadRegistryAsync(token);
        if (check == CredentialCheck.Registry && _current is not null && !_needsFastRetry && health.IsHealthy
            && registry is not null && registry.Matches(_registry))
        {
            IdentityTelemetry.UnchangedKeyRegistry.Add(1);
            return;
        }

        // Only a completely published set can make a later registry notification a no-op.
        _registry = null;
        var encryption = check == CredentialCheck.Full || _needsFastRetry ? null : _current?.Encryption;
        // Stop signing before vault I/O. A replacement absent from this replica may still load successfully.
        if (registry is not null && !ScrubDeniedFromCurrent(registry.Denied, registry.Active))
        {
            ClearPublished();
        }

        var outcome = await keyManager.LoadPublishedMaterialAsync(registry, _current?.ActiveKeyId, encryption, token);
        if (outcome.Material is not null)
        {
            var signing = outcome.Material.PublishedSigningKeys.ToList();
            _current = new Material(
                signing,
                outcome.Material.EncryptionKey,
                BuildJwksBytes(signing),
                outcome.Material.ActiveSigningKey.Kid ?? string.Empty);
            _needsFastRetry = outcome.NeedsFastRetry;
            cache.Clear();
            discovery?.Invalidate();
            health.MarkHealthy();
            if (!_needsFastRetry && registry?.PublishedKeyCount == signing.Count)
            {
                _registry = registry;
            }

            return;
        }

        if (outcome.CanKeepVerifiedFallback && _current is not null)
        {
            MergeSupplementalIntoCurrent(outcome.VerifiedSupplementalKeys, outcome.DeniedKeyIds);
            _needsFastRetry = true;
            if (outcome.KeepReady)
            {
                health.MarkHealthy();
            }
            else
            {
                health.MarkUnhealthy();
            }

            return;
        }

        Withdraw(outcome.Failure?.Code ?? "credentials_unavailable");
    }

    private void MergeSupplementalIntoCurrent(
        IReadOnlyList<SigningCredentials>? supplementalKeys,
        IReadOnlySet<string> deniedKeyIds)
    {
        var current = _current;
        if (current is null || supplementalKeys is null || supplementalKeys.Count == 0)
        {
            return;
        }

        var existingKids = current.Signing
            .Select(s => s.Kid ?? string.Empty)
            .ToHashSet(StringComparer.Ordinal);
        var merged = new List<SigningCredentials>(current.Signing);
        var added = false;
        foreach (var key in supplementalKeys)
        {
            var kid = key.Kid ?? string.Empty;
            if (string.IsNullOrEmpty(kid) || deniedKeyIds.Contains(kid) || !existingKids.Add(kid))
            {
                continue;
            }

            merged.Add(key);
            added = true;
        }

        if (added)
        {
            _current = current with
            {
                Signing = merged,
                JwksBytes = BuildJwksBytes(merged),
            };
            cache.Clear();
            discovery?.Invalidate();
        }
    }

    private bool ScrubDeniedFromCurrent(IReadOnlySet<string> deniedKeyIds, string? registryActiveKeyId)
    {
        var current = _current;
        if (current is null || deniedKeyIds.Count == 0)
        {
            return true;
        }

        var remaining = current.Signing
            .Where(s => !deniedKeyIds.Contains(s.Kid ?? string.Empty))
            .ToList();
        var activeDenied = deniedKeyIds.Contains(current.ActiveKeyId);

        if (activeDenied)
        {
            var replacement = string.IsNullOrWhiteSpace(registryActiveKeyId)
                ? null
                : remaining.FirstOrDefault(s => string.Equals(s.Kid, registryActiveKeyId, StringComparison.Ordinal));
            if (replacement is null)
            {
                return false;
            }

            remaining.Remove(replacement);
            remaining.Insert(0, replacement);
            _current = current with
            {
                Signing = remaining,
                JwksBytes = BuildJwksBytes(remaining),
                ActiveKeyId = replacement.Kid ?? string.Empty,
            };
            cache.Clear();
            discovery?.Invalidate();
            return true;
        }

        if (remaining.Count < current.Signing.Count)
        {
            _current = current with
            {
                Signing = remaining,
                JwksBytes = BuildJwksBytes(remaining),
            };
            cache.Clear();
            discovery?.Invalidate();
        }

        return true;
    }

    public void Dispose() => _reload.Dispose();

    private void Withdraw(string reason = "credentials_unavailable")
    {
        keyManager?.LogCredentialsWithdrawn(reason);
        ClearPublished();
    }

    private void ClearPublished()
    {
        _registry = null;
        _current = null;
        _needsFastRetry = true;
        health.MarkUnhealthy();
        cache.Clear();
        discovery?.Invalidate();
    }

    private async Task<ErrorOr<Material>> ReadStandaloneMaterialAsync(CancellationToken token)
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

        var encCreds = new EncryptingCredentials(
            encryption.Value,
            SecurityAlgorithms.Aes256KW,
            SecurityAlgorithms.Aes256CbcHmacSha512);
        return new Material(keys, encCreds, BuildJwksBytes(keys), keys[0].Kid ?? string.Empty);
    }

    public void Configure(OpenIddictServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var material = _current ?? throw new InvalidOperationException("Server credentials unavailable.");
        options.ConfigurationEndpointUris.Clear();
        options.JsonWebKeySetEndpointUris.Clear();
        foreach (var key in material.Signing)
        {
            options.SigningCredentials.Add(key);
        }

        options.EncryptionCredentials.Add(material.Encryption);
    }

    private static byte[] BuildJwksBytes(IReadOnlyList<SigningCredentials> signingKeys)
    {
        using var stream = new MemoryStream(1024);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteStartArray("keys");
            foreach (var creds in signingKeys)
            {
                if (creds.Key is not RsaSecurityKey rsaKey)
                {
                    continue;
                }

                var parameters = rsaKey.Rsa is not null
                    ? rsaKey.Rsa.ExportParameters(includePrivateParameters: false)
                    : rsaKey.Parameters;
                writer.WriteStartObject();
                writer.WriteString("kty", "RSA");
                writer.WriteString("use", "sig");
                writer.WriteString("alg", "RS256");
                writer.WriteString("kid", rsaKey.KeyId);
                writer.WriteString("n", Base64UrlEncoder.Encode(parameters.Modulus!));
                writer.WriteString("e", Base64UrlEncoder.Encode(parameters.Exponent!));
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }
}
