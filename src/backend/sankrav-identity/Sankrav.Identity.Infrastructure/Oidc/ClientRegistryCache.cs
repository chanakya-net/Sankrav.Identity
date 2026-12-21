using System.Text.Json;
using ErrorOr;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed partial class ClientRegistryCache(
    Func<NpgsqlDataSource> databaseFactory,
    IOptions<OidcServerOptions> options,
    TimeProvider clock,
    ILogger<ClientRegistryCache>? logger = null) : IClientRegistryReader, IClientRegistryAdmin, IDisposable
{
    private readonly ILogger<ClientRegistryCache> _logger = logger ?? NullLogger<ClientRegistryCache>.Instance;

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Client registry exceeds cache cap of {MaxEntries} entries; extra clients are not cached and will be rejected.")]
    private static partial void LogRegistryCapExceeded(ILogger logger, int maxEntries);
    private const string SelectColumns = """
        application_id, client_id, product, platform, environment, client_type, display_name,
        redirect_uris, logout_uris, backchannel_logout_uri, event_endpoint_uri, scopes,
        key_references, owner, disabled, updated_by, updated_at_utc, shared_device_default, invitation_days
        """;

    private sealed record RegistrySnapshot(
        Dictionary<string, ClientRegistration> ByClientId,
        Dictionary<string, ClientRegistration> ByApplicationId,
        HashSet<string> ServiceClientIds,
        DateTimeOffset ExpiresAtUtc);

    private readonly SemaphoreSlim _reloadLock = new(1, 1);
    private volatile RegistrySnapshot? _snapshot;

    public int CachedCount => _snapshot?.ByClientId.Count ?? 0;

    public async ValueTask<ClientRegistration?> FindByClientIdAsync(
        string clientId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            return null;
        }

        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        return snapshot.ByClientId.TryGetValue(clientId.Trim(), out var found) ? found : null;
    }

    public async ValueTask<ClientAdmission?> FindForAdmissionAsync(string clientId, CancellationToken cancellationToken)
    {
        if (await FindByClientIdAsync(clientId, cancellationToken) is null)
        {
            return null;
        }

        // Keep unknown-client traffic bounded by the cache; observe committed control changes for known clients.
        const string sql = $"""
            SELECT {SelectColumns},
                admission_held OR EXISTS(SELECT 1 FROM public.identity_feature_switches WHERE name='client_emergency_disable' AND enabled),
                EXISTS(SELECT 1 FROM public.identity_feature_switches WHERE name='mfa_customer_mandatory' AND enabled)
            FROM public.identity_client_registrations
            WHERE client_id = @client_id
            """;
        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue("client_id", clientId.Trim());
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new ClientAdmission(ReadRegistration(reader), reader.GetBoolean(19), reader.GetBoolean(20))
            : null;
    }

    public async ValueTask<ClientRegistration?> FindByApplicationIdAsync(
        string applicationId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(applicationId))
        {
            return null;
        }

        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        return snapshot.ByApplicationId.TryGetValue(applicationId.Trim(), out var found) ? found : null;
    }

    public async ValueTask<IReadOnlyList<ClientRegistration>> GetActiveClientsAsync(
        CancellationToken cancellationToken)
    {
        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        return snapshot.ByClientId.Values
            .Where(c => !c.Disabled)
            .OrderBy(c => c.Product, StringComparer.Ordinal)
            .ThenBy(c => c.ClientId, StringComparer.Ordinal)
            .ToArray();
    }

    public async ValueTask<IReadOnlyList<string>> GetServiceProductsAsync(CancellationToken cancellationToken)
    {
        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        return snapshot.ServiceClientIds.Select(id => snapshot.ByClientId[id].Product)
            .Distinct(StringComparer.Ordinal).OrderBy(p => p, StringComparer.Ordinal).ToArray();
    }

    public async ValueTask<bool> IsPostLogoutRedirectAllowedAsync(
        string postLogoutRedirectUri,
        string? clientId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(postLogoutRedirectUri))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(clientId))
        {
            var client = await FindByClientIdAsync(clientId, cancellationToken);
            return client is { Disabled: false } && client.HasLogoutUri(postLogoutRedirectUri);
        }

        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        return snapshot.ByClientId.Values.Any(c => !c.Disabled && c.HasLogoutUri(postLogoutRedirectUri));
    }

    public void Invalidate(string? clientId = null) => _snapshot = null;

    public async Task RefreshAsync(CancellationToken cancellationToken)
    {
        try
        {
            await LoadFreshSnapshotAsync(cancellationToken, forceReload: true);
        }
        catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException)
        {
            // Keep last valid snapshot until next reload/TTL; avoid wiping hot-path cache on transient outage.
        }
    }

    public async Task<IReadOnlyList<ClientRegistration>> ListAsync(CancellationToken cancellationToken)
    {
        var snapshot = await LoadFreshSnapshotAsync(cancellationToken, forceReload: true);
        return snapshot.ByClientId.Values
            .OrderBy(c => c.Environment, StringComparer.Ordinal)
            .ThenBy(c => c.ClientId, StringComparer.Ordinal)
            .ToList();
    }

    public async Task<ErrorOr<ClientRegistration>> SetDisabledAsync(
        string clientId,
        bool disabled,
        string actor,
        string reason,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            return Errors.Oidc.ClientMetadataInvalid;
        }

        if (string.IsNullOrWhiteSpace(actor))
        {
            return Errors.FeatureSwitch.ActorRequired;
        }

        if (string.IsNullOrWhiteSpace(reason))
        {
            return Errors.FeatureSwitch.ReasonRequired;
        }

        var normalized = clientId.Trim();
        var now = clock.GetUtcNow();
        const string sql = $"""
            WITH changed AS (
              UPDATE public.identity_client_registrations
              SET disabled = @disabled, service_retained_during_publication=false, updated_by = @actor, updated_at_utc = @now
              WHERE client_id = @client_id
                AND (@disabled OR management_authority='seed' OR EXISTS (
                  SELECT 1 FROM public.identity_registration_activations a
                  WHERE a.client_id=@client_id AND a.revision=identity_client_registrations.active_revision))
              RETURNING {SelectColumns}
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'client_registry', @outcome, @now FROM changed
            )
            SELECT {SelectColumns}
            FROM changed
            CROSS JOIN LATERAL pg_notify('identity_client_registry_changed', client_id);
            """;

        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue("disabled", disabled);
        cmd.Parameters.AddWithValue("actor", actor.Trim());
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("client_id", normalized);
        cmd.Parameters.AddWithValue("outcome", disabled ? $"disable:{normalized}" : $"enable:{normalized}");

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return Errors.Oidc.ClientNotFound;
        }

        var updated = ReadRegistration(reader);
        ApplyUpdateToSnapshot(updated, now);
        return updated;
    }

    public void Dispose() => _reloadLock.Dispose();

    private async ValueTask<RegistrySnapshot> GetOrLoadSnapshotAsync(CancellationToken cancellationToken)
    {
        var current = _snapshot;
        if (current is not null && current.ExpiresAtUtc > clock.GetUtcNow())
        {
            return current;
        }

        return await LoadFreshSnapshotAsync(cancellationToken);
    }

    private async Task<RegistrySnapshot> LoadFreshSnapshotAsync(
        CancellationToken cancellationToken,
        bool forceReload = false)
    {
        await _reloadLock.WaitAsync(cancellationToken);
        try
        {
            var current = _snapshot;
            var now = clock.GetUtcNow();
            if (!forceReload && current is not null && current.ExpiresAtUtc > now)
            {
                return current;
            }

            const string sql = $"""
                SELECT {SelectColumns}, service_retained_during_publication
                FROM public.identity_client_registrations
                ORDER BY environment, client_id
                LIMIT @limit
                """;

            var maxEntries = Math.Max(1, options.Value.ClientCacheMaxEntries);
            var ttlSeconds = Math.Max(1, options.Value.ClientCacheTtlSeconds);
            var byClientId = new Dictionary<string, ClientRegistration>(StringComparer.Ordinal);
            var byAppId = new Dictionary<string, ClientRegistration>(StringComparer.Ordinal);
            var serviceClientIds = new HashSet<string>(StringComparer.Ordinal);

            await using var cmd = databaseFactory().CreateCommand(sql);
            cmd.Parameters.AddWithValue("limit", maxEntries + 1);
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            var truncated = false;
            while (await reader.ReadAsync(cancellationToken))
            {
                if (byClientId.Count >= maxEntries)
                {
                    truncated = true;
                    break;
                }

                var item = ReadRegistration(reader);
                byClientId[item.ClientId] = item;
                byAppId[item.ApplicationId] = item;
                if (!item.Disabled || reader.GetBoolean(19))
                {
                    serviceClientIds.Add(item.ClientId);
                }
            }

            if (truncated)
            {
                LogRegistryCapExceeded(_logger, maxEntries);
            }

            var loaded = new RegistrySnapshot(byClientId, byAppId, serviceClientIds, now.AddSeconds(ttlSeconds));
            _snapshot = loaded;
            return loaded;
        }
        finally
        {
            _reloadLock.Release();
        }
    }

    private void ApplyUpdateToSnapshot(ClientRegistration updated, DateTimeOffset now)
    {
        var current = _snapshot;
        if (current is null)
        {
            return;
        }

        var ttlSeconds = Math.Max(1, options.Value.ClientCacheTtlSeconds);
        var byClientId = new Dictionary<string, ClientRegistration>(current.ByClientId, StringComparer.Ordinal)
        {
            [updated.ClientId] = updated,
        };
        var byAppId = new Dictionary<string, ClientRegistration>(current.ByApplicationId, StringComparer.Ordinal)
        {
            [updated.ApplicationId] = updated,
        };
        var serviceClientIds = new HashSet<string>(current.ServiceClientIds, StringComparer.Ordinal);
        if (updated.Disabled)
        {
            serviceClientIds.Remove(updated.ClientId);
        }
        else
        {
            serviceClientIds.Add(updated.ClientId);
        }
        _snapshot = new RegistrySnapshot(byClientId, byAppId, serviceClientIds, now.AddSeconds(ttlSeconds));
    }

    private static ClientRegistration ReadRegistration(NpgsqlDataReader reader)
    {
        var spec = new ClientRegistrationSpec(
            reader.GetString(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            reader.GetString(5),
            reader.GetString(6),
            reader.GetFieldValue<string[]>(7),
            reader.GetFieldValue<string[]>(8),
            reader.IsDBNull(9) ? null : reader.GetString(9),
            reader.IsDBNull(10) ? null : reader.GetString(10),
            reader.GetFieldValue<string[]>(11),
            reader.GetFieldValue<string[]>(12),
            reader.GetString(13),
            reader.GetBoolean(14),
            reader.GetString(15),
            reader.GetBoolean(17));
        var created = ClientRegistration.Create(spec, reader.GetFieldValue<DateTimeOffset>(16), reader.GetInt32(18));
        return created.IsError
            ? throw new InvalidOperationException($"Stored client registration '{spec.ClientId}' is invalid: {created.FirstError.Code}")
            : created.Value;
    }

    internal static string SerializeStringArray(string[] values) => JsonSerializer.Serialize(values);
}
