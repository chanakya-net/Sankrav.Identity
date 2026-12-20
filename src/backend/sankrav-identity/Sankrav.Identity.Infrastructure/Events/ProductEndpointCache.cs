using System.Collections.Frozen;
using Npgsql;
using Sankrav.Identity.Application.Events;

namespace Sankrav.Identity.Infrastructure.Events;

public sealed record ClientLogoutTarget(string ClientId, string BackchannelLogoutUri, bool Enabled);

public sealed record ProductDeliveryEndpoints(
    string Product,
    string? EventEndpointUri,
    IReadOnlyList<ClientLogoutTarget> LogoutTargets);

public sealed class ProductEndpointCache(
    NpgsqlDataSource database,
    TimeProvider clock) : IDisposable
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(30);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private FrozenDictionary<string, ProductDeliveryEndpoints>? _snapshot;
    private long _expiresAtUtcTicks;
    private long _generation;

    public void Invalidate()
    {
        Interlocked.Increment(ref _generation);
        Interlocked.Exchange(ref _expiresAtUtcTicks, 0);
    }

    public async Task<ProductDeliveryEndpoints?> GetAsync(string product, CancellationToken cancellationToken)
    {
        var map = await GetSnapshotAsync(cancellationToken);
        return map.TryGetValue(product, out var endpoints) ? endpoints : null;
    }

    public async Task<FrozenDictionary<string, ProductDeliveryEndpoints>> GetSnapshotAsync(
        CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var current = Volatile.Read(ref _snapshot);
        if (current is not null && now.UtcTicks < Interlocked.Read(ref _expiresAtUtcTicks))
        {
            return current;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            now = clock.GetUtcNow();
            current = Volatile.Read(ref _snapshot);
            if (current is not null && now.UtcTicks < Interlocked.Read(ref _expiresAtUtcTicks))
            {
                return current;
            }

            var loadGen = Interlocked.Read(ref _generation);
            const string sql = """
                SELECT
                  cr.product,
                  cr.client_id,
                  cr.event_endpoint_uri,
                  cr.backchannel_logout_uri,
                  COALESCE(dc.enabled, true) AS logout_enabled
                FROM public.identity_client_registrations cr
                LEFT JOIN public.identity_delivery_controls dc
                  ON dc.scope_kind = 'client_logout' AND dc.scope_key = cr.client_id
                ORDER BY cr.product, cr.disabled ASC, cr.client_id
                """;

            var grouped = new Dictionary<string, (string? EventUri, List<ClientLogoutTarget> Logouts)>(StringComparer.Ordinal);
            await using var cmd = database.CreateCommand(sql);
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                var product = reader.GetString(0);
                var clientId = reader.GetString(1);
                var eventUri = reader.IsDBNull(2) ? null : reader.GetString(2);
                var logoutUri = reader.IsDBNull(3) ? null : reader.GetString(3);
                var logoutEnabled = reader.GetBoolean(4);

                if (!grouped.TryGetValue(product, out var entry))
                {
                    entry = (null, []);
                }

                if (string.IsNullOrWhiteSpace(entry.EventUri) && !string.IsNullOrWhiteSpace(eventUri))
                {
                    entry.EventUri = eventUri;
                }

                if (!string.IsNullOrWhiteSpace(logoutUri))
                {
                    entry.Logouts.Add(new ClientLogoutTarget(clientId, logoutUri, logoutEnabled));
                }

                grouped[product] = entry;
            }

            var built = grouped.ToFrozenDictionary(
                kv => kv.Key,
                kv => new ProductDeliveryEndpoints(kv.Key, kv.Value.EventUri, kv.Value.Logouts.ToArray()),
                StringComparer.Ordinal);
            Volatile.Write(ref _snapshot, built);
            var expiryTicks = Interlocked.Read(ref _generation) == loadGen ? now.Add(CacheTtl).UtcTicks : 0;
            Interlocked.Exchange(ref _expiresAtUtcTicks, expiryTicks);
            return built;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();
}
