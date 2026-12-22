using System.Text.Json;
using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed partial class ClientRegistryCache(
    Func<NpgsqlDataSource> databaseFactory,
    IOptions<OidcServerOptions> options,
    TimeProvider clock) : IClientRegistryReader, IClientRegistryAdmin, IDisposable
{
    private const string SelectColumns = """
        application_id, client_id, product, platform, environment, client_type, display_name,
        redirect_uris, logout_uris, backchannel_logout_uri, event_endpoint_uri, scopes,
        key_references, owner, disabled, updated_by, updated_at_utc, shared_device_default, invitation_days
        """;

    private sealed record RegistrySnapshot(
        Dictionary<string, ClientRegistration> ByClientId,
        Dictionary<string, ClientRegistration> ByApplicationId,
        Dictionary<string, string> Services,
        bool Overflow,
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
        return snapshot.ByClientId.TryGetValue(clientId, out var found) ? found
            : snapshot.Overflow ? await LookupAsync("client_id", clientId, cancellationToken) : null;
    }

    public async ValueTask<ClientAdmission?> FindForAdmissionAsync(string clientId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(clientId) || clientId.Length > 128)
        {
            return null;
        }

        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        if (!snapshot.Overflow && !snapshot.ByClientId.ContainsKey(clientId))
        {
            return null;
        }

        // Authorization always uses the indexed, effective row, including immediately after a switch.
        const string sql = $"""
            SELECT {SelectColumns},
                admission_held OR EXISTS(SELECT 1 FROM public.identity_feature_switches WHERE name='client_emergency_disable' AND enabled),
                EXISTS(SELECT 1 FROM public.identity_feature_switches WHERE name='mfa_customer_mandatory' AND enabled),
                active_revision, c.invitations, c.bound_enrollment, c.sign_in_after_setup,
                (SELECT digest FROM identity_effective_credentials WHERE name='identity--code-redemption--' || @client_id),
                admission_testing
            FROM public.identity_client_registrations
            LEFT JOIN public.identity_client_capabilities c USING(client_id)
            WHERE client_id = @client_id
            """;
        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue("client_id", clientId);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new ClientAdmission(ReadRegistration(reader), reader.GetBoolean(19), reader.GetBoolean(20))
            {
                Revision = reader.GetInt64(21),
                Invitations = !reader.IsDBNull(22) && reader.GetBoolean(22),
                BoundEnrollment = !reader.IsDBNull(23) && reader.GetBoolean(23),
                SignInAfterSetup = !reader.IsDBNull(24) && reader.GetBoolean(24),
                RedemptionDigest = reader.IsDBNull(25) ? null : reader.GetString(25),
                Testing = reader.GetBoolean(26)
            }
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
        return snapshot.ByApplicationId.TryGetValue(applicationId, out var found) ? found
            : snapshot.Overflow ? await LookupAsync("application_id", applicationId, cancellationToken) : null;
    }

    public async ValueTask<IReadOnlyList<ClientRegistration>> GetActiveClientsAsync(
        CancellationToken cancellationToken)
    {
        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        var records = snapshot.Overflow ? await ListAsync(cancellationToken) : snapshot.ByClientId.Values.AsEnumerable();
        return records
            .Where(c => !c.Disabled)
            .OrderBy(c => c.Product, StringComparer.Ordinal)
            .ThenBy(c => c.ClientId, StringComparer.Ordinal)
            .ToArray();
    }

    public async ValueTask<string?> SelectServiceAsync(string purpose, string digest, CancellationToken cancellationToken)
    {
        var snapshot = await GetOrLoadSnapshotAsync(cancellationToken);
        var prefix = "identity--" + purpose + "--";
        if (snapshot.Services.TryGetValue(digest, out var name))
        {
            return name.StartsWith(prefix, StringComparison.Ordinal) ? name[prefix.Length..] : null;
        }
        return await FindCredentialOwnerAsync(purpose, digest, cancellationToken);
    }

    public async ValueTask<string?> FindCredentialOwnerAsync(string purpose, string digest, CancellationToken cancellationToken)
    {
        const string sql = """
            SELECT name FROM identity_effective_credentials
            WHERE digest=$1 AND starts_with(name,$2)
            AND ($2='identity--product-invitation--' OR EXISTS (
                SELECT FROM identity_client_registrations r
                WHERE r.product=substr(name,length($2)+1) AND NOT r.disabled))
            """;
        var prefix = "identity--" + purpose + "--";
        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue(digest);
        cmd.Parameters.AddWithValue(prefix);
        return await cmd.ExecuteScalarAsync(cancellationToken) is string name ? name[prefix.Length..] : null;
    }

    private async Task<ClientRegistration?> LookupAsync(string column, string id, CancellationToken ct)
    {
        var sql = $"SELECT {SelectColumns} FROM public.identity_client_registrations WHERE {column}=$1";
        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue(id);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadRegistration(reader) : null;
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
            var client = (await FindForAdmissionAsync(clientId, cancellationToken))?.Registration;
            return client is { Disabled: false } && client.HasLogoutUri(postLogoutRedirectUri);
        }

        const string sql = "SELECT EXISTS(SELECT FROM identity_client_registrations WHERE NOT disabled AND $1=ANY(logout_uris))";
        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue(postLogoutRedirectUri);
        return await cmd.ExecuteScalarAsync(cancellationToken) is true;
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
        const string sql = $"""
            SELECT {SelectColumns} FROM identity_client_registrations
            WHERE client_id > $1 ORDER BY client_id LIMIT $2
            """;
        var pageSize = Math.Clamp(options.Value.ClientCacheMaxEntries, 1, 1024);
        var rows = new List<ClientRegistration>();
        await using var conn = await databaseFactory().OpenConnectionAsync(cancellationToken);
        await using var tx = await conn.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, cancellationToken);
        do
        {
            await using var cmd = new NpgsqlCommand(sql, conn, tx);
            cmd.Parameters.AddWithValue(rows.Count == 0 ? "" : rows[^1].ClientId);
            cmd.Parameters.AddWithValue(pageSize);
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            var count = 0;
            while (await reader.ReadAsync(cancellationToken))
            {
                rows.Add(ReadRegistration(reader));
                count++;
            }
            if (count < pageSize)
            {
                break;
            }
        }
        while (true);
        await tx.CommitAsync(cancellationToken);
        return rows.OrderBy(c => c.Environment, StringComparer.Ordinal).ThenBy(c => c.ClientId, StringComparer.Ordinal).ToList();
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

        // End the reader lifetime exactly once before the refresh can reuse this pooled connector.
        ClientRegistration updated;
        await using (var reader = await cmd.ExecuteReaderAsync(cancellationToken))
        {
            if (!await reader.ReadAsync(cancellationToken))
            {
                return Errors.Oidc.ClientNotFound;
            }
            updated = ReadRegistration(reader);
        }
        Invalidate();
        await RefreshAsync(cancellationToken);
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

    internal async Task ReloadAsync(CancellationToken ct) => await LoadFreshSnapshotAsync(ct, forceReload: true);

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
                SELECT {SelectColumns},
                    (SELECT digest FROM identity_effective_credentials WHERE name='identity--status-query--' || product),
                    (SELECT digest FROM identity_effective_credentials WHERE name='identity--product-signal--' || product)
                FROM public.identity_client_registrations
                ORDER BY environment, client_id
                LIMIT @limit
                """;

            var maxEntries = Math.Clamp(options.Value.ClientCacheMaxEntries, 1, 65536);
            var ttlSeconds = Math.Max(1, options.Value.ClientCacheTtlSeconds);
            var byClientId = new Dictionary<string, ClientRegistration>(StringComparer.Ordinal);
            var byAppId = new Dictionary<string, ClientRegistration>(StringComparer.Ordinal);
            var services = new Dictionary<string, string>(StringComparer.Ordinal);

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
                if (!item.Disabled && !reader.IsDBNull(19))
                {
                    services[reader.GetString(19)] = "identity--status-query--" + item.Product;
                }
                if (!item.Disabled && !reader.IsDBNull(20))
                {
                    services[reader.GetString(20)] = "identity--product-signal--" + item.Product;
                }
            }

            var loaded = new RegistrySnapshot(byClientId, byAppId, services, truncated, now.AddSeconds(ttlSeconds));
            _snapshot = loaded;
            return loaded;
        }
        finally
        {
            _reloadLock.Release();
        }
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
