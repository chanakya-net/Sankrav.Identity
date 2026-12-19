using System.Text.Json;
using System.Text.Json.Serialization;
using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Infrastructure.Portal;

internal sealed record BoundClientRowDto(
    string ClientId,
    string Product,
    string DisplayName,
    string? PrimaryRedirect,
    DateTimeOffset LastIssuedAtUtc,
    bool Revoked);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(BoundClientRowDto[]))]
internal sealed partial class SessionStoreJsonContext : JsonSerializerContext;

internal sealed class ProviderSessionStore(
    NpgsqlDataSource database,
    CredentialWriter credentials,
    IClientRegistryReader registry,
    IOptions<PortalOptions> portalOptions,
    TimeProvider clock) : ISessionService
{
    internal const string CreateSessionSql = """
        WITH saved AS (
          INSERT INTO public.identity_provider_sessions
            (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc,
             last_seen_at_utc, idle_expires_at_utc, absolute_expires_at_utc, security_revision)
          VALUES
            (@sid, @actor, @now, @amr, @mode, @device, @now, @now, @idle_exp, @abs_exp, @rev)
          ON CONFLICT (session_id) DO UPDATE
          SET auth_time_utc = EXCLUDED.auth_time_utc,
              amr = EXCLUDED.amr,
              mode = EXCLUDED.mode,
              device_label = EXCLUDED.device_label,
              last_seen_at_utc = EXCLUDED.last_seen_at_utc,
              idle_expires_at_utc = EXCLUDED.idle_expires_at_utc,
              security_revision = EXCLUDED.security_revision
          WHERE public.identity_provider_sessions.actor = EXCLUDED.actor
            AND public.identity_provider_sessions.revoked_at_utc IS NULL
          RETURNING session_id
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT @actor, 'session', 'created:' || @mode, @now FROM saved
        )
        SELECT EXISTS(SELECT 1 FROM saved)
        """;

    internal const string UpgradeSessionSql = """
        UPDATE public.identity_provider_sessions
        SET auth_time_utc = @now,
            amr = @amr,
            security_revision = @rev,
            last_seen_at_utc = @now
        WHERE session_id = @sid AND actor = @actor AND revoked_at_utc IS NULL AND absolute_expires_at_utc > @now
        """;

    internal const string GetDevicesKeysetSql = """
        SELECT ps.session_id, ps.mode, ps.device_label, ps.auth_time_utc, ps.last_seen_at_utc,
          ps.idle_expires_at_utc, ps.absolute_expires_at_utc, ps.amr,
          COALESCE((
            SELECT json_agg(json_build_object(
              'clientId', b.client_id,
              'product', COALESCE(cr.product, 'unknown'),
              'displayName', COALESCE(cr.display_name, b.client_id),
              'primaryRedirect', cr.redirect_uris[1],
              'lastIssuedAtUtc', b.last_issued_at_utc,
              'revoked', b.revoked_at_utc IS NOT NULL
            ) ORDER BY b.last_issued_at_utc DESC)
            FROM public.identity_session_client_bindings b
            LEFT JOIN public.identity_client_registrations cr ON cr.client_id = b.client_id
            WHERE b.subject = ps.actor AND b.session_id = ps.session_id
          ), '[]'::json)::text AS bindings_json
        FROM public.identity_provider_sessions ps
        WHERE ps.actor = @actor
          AND ps.revoked_at_utc IS NULL
          AND ps.idle_expires_at_utc > @now
          AND ps.absolute_expires_at_utc > @now
          AND (@cursor_time IS NULL OR (ps.last_seen_at_utc, ps.session_id) < (@cursor_time, @cursor_sid))
        ORDER BY ps.last_seen_at_utc DESC, ps.session_id DESC
        LIMIT @page_limit
        """;

    internal const string SignOutOneSessionSql = """
        WITH revoked_session AS (
          UPDATE public.identity_provider_sessions
          SET revoked_at_utc = @now, revocation_reason = @reason
          WHERE session_id = @sid AND actor = @actor AND revoked_at_utc IS NULL
          RETURNING session_id, actor, security_revision
        ), revoked_bindings AS (
          UPDATE public.identity_session_client_bindings b
          SET revoked_at_utc = COALESCE(b.revoked_at_utc, @now)
          FROM revoked_session rs
          WHERE b.subject = rs.actor AND b.session_id = rs.session_id AND b.revoked_at_utc IS NULL
        ), ev AS (
          INSERT INTO public.account_event (actor, event_type, revision, recorded)
          SELECT actor, 'SessionRevoked', security_revision, @now FROM revoked_session
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT actor, 'session', @reason, @now FROM revoked_session
        )
        SELECT EXISTS(SELECT 1 FROM revoked_session)
        """;

    public async Task<ErrorOr<ProviderSessionRecord>> CreateSessionAsync(CreateSessionCommand command, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(command);
        var now = clock.GetUtcNow();
        var cfg = portalOptions.Value;
        var mode = SessionModes.Normalize(command.Mode);
        var (idleExp, absExp) = ComputeExpiry(mode, now, cfg);
        var amr = command.Amr
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(m => m.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var device = Truncate(command.DeviceLabel, 160);

        try
        {
            await using var cmd = database.CreateCommand(CreateSessionSql);
            cmd.Parameters.AddWithValue("sid", command.SessionId);
            cmd.Parameters.AddWithValue("actor", command.AccountId);
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.Add(new NpgsqlParameter("amr", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = amr });
            cmd.Parameters.AddWithValue("mode", mode);
            cmd.Parameters.AddWithValue("device", device);
            cmd.Parameters.AddWithValue("idle_exp", idleExp);
            cmd.Parameters.AddWithValue("abs_exp", absExp);
            cmd.Parameters.AddWithValue("rev", command.SecurityRevision);
            if (await cmd.ExecuteScalarAsync(ct) is not true)
            {
                return Errors.Account.Invalid;
            }

            return new ProviderSessionRecord(command.SessionId, mode, now, idleExp, absExp, amr);
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<Success>> UpgradeSessionAssuranceAsync(
        string sessionId,
        Guid accountId,
        long securityRevision,
        IReadOnlyList<string> amr,
        CancellationToken ct)
    {
        var normalized = amr
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(m => m.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        try
        {
            await using var cmd = database.CreateCommand(UpgradeSessionSql);
            cmd.Parameters.AddWithValue("sid", sessionId);
            cmd.Parameters.AddWithValue("actor", accountId);
            cmd.Parameters.AddWithValue("rev", securityRevision);
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            cmd.Parameters.Add(new NpgsqlParameter("amr", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = normalized });
            return await cmd.ExecuteNonQueryAsync(ct) == 1 ? Result.Success : Errors.Portal.SessionNotFound;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<DevicesSnapshot>> GetDevicesAsync(
        Guid accountId,
        string currentSessionId,
        DateTimeOffset? beforeLastSeenUtc,
        string? beforeSessionId,
        CancellationToken ct)
    {
        var pageSize = Math.Clamp(portalOptions.Value.DevicesPageSize, 1, 50);
        try
        {
            await using var cmd = database.CreateCommand(GetDevicesKeysetSql);
            cmd.Parameters.AddWithValue("actor", accountId);
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            cmd.Parameters.AddWithValue("cursor_time", NpgsqlDbType.TimestampTz, (object?)beforeLastSeenUtc ?? DBNull.Value);
            cmd.Parameters.AddWithValue("cursor_sid", NpgsqlDbType.Varchar, (object?)beforeSessionId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("page_limit", pageSize + 1);

            var rows = new List<DeviceSessionItem>(pageSize + 1);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                rows.Add(ReadDeviceSession(reader, currentSessionId));
            }

            var hasMore = rows.Count > pageSize;
            var page = hasMore ? rows.Take(pageSize).ToArray() : rows.ToArray();
            var nextTime = hasMore && page.Length > 0 ? page[^1].LastSeenAtUtc : (DateTimeOffset?)null;
            var nextSid = hasMore && page.Length > 0 ? page[^1].SessionId : null;
            return new DevicesSnapshot(page, nextTime, nextSid);
        }
        catch (NpgsqlException)
        {
            return Errors.Portal.SessionsUnavailable;
        }
    }

    public async Task<ErrorOr<Success>> SignOutSessionAsync(
        Guid accountId,
        string targetSessionId,
        string reason,
        CancellationToken ct)
    {
        try
        {
            await using var cmd = database.CreateCommand(SignOutOneSessionSql);
            cmd.Parameters.AddWithValue("sid", targetSessionId);
            cmd.Parameters.AddWithValue("actor", accountId);
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            cmd.Parameters.AddWithValue("reason", Truncate(reason, 64));
            return await cmd.ExecuteScalarAsync(ct) is true ? Result.Success : Errors.Portal.SessionNotFound;
        }
        catch (NpgsqlException)
        {
            return Errors.Portal.SessionsUnavailable;
        }
    }

    public async Task<ErrorOr<SignOutEverywhereResult>> SignOutEverywhereAsync(
        Guid accountId,
        long expectedRevision,
        CancellationToken ct)
    {
        try
        {
            var result = await credentials.SignOutEverywhereAsync(accountId, expectedRevision, clock.GetUtcNow(), ct);
            if (!result.HasValue)
            {
                return Errors.Account.Restart;
            }

            var (newRev, revokedCount, clientIds) = result.Value;
            var productNames = new List<string>(clientIds.Length);
            foreach (var cid in clientIds)
            {
                var client = await registry.FindByClientIdAsync(cid, ct);
                productNames.Add(client?.DisplayName ?? cid);
            }

            return new SignOutEverywhereResult(
                newRev,
                revokedCount,
                productNames.Distinct(StringComparer.Ordinal).ToArray(),
                clientIds.Distinct(StringComparer.Ordinal).ToArray());
        }
        catch (NpgsqlException)
        {
            return Errors.Portal.SessionsUnavailable;
        }
    }

    private static (DateTimeOffset IdleExp, DateTimeOffset AbsExp) ComputeExpiry(
        string mode,
        DateTimeOffset now,
        PortalOptions cfg) =>
        mode == SessionModes.Remembered
            ? (now.AddDays(Math.Max(1, cfg.RememberedIdleDays)), now.AddDays(Math.Max(1, cfg.RememberedAbsoluteDays)))
            : (now.AddHours(Math.Max(1, cfg.BrowserAbsoluteHours)), now.AddHours(Math.Max(1, cfg.BrowserAbsoluteHours)));

    private static DeviceSessionItem ReadDeviceSession(NpgsqlDataReader reader, string currentSessionId)
    {
        var sid = reader.GetString(0);
        var rawBindings = JsonSerializer.Deserialize(reader.GetString(8), SessionStoreJsonContext.Default.BoundClientRowDtoArray) ?? [];
        var products = rawBindings
            .Select(b => new BoundProductSummary(
                b.ClientId,
                b.Product,
                b.DisplayName,
                ExtractOrigin(b.PrimaryRedirect),
                b.LastIssuedAtUtc,
                b.Revoked))
            .ToArray();
        return new DeviceSessionItem(
            sid,
            reader.GetString(1),
            reader.GetString(2),
            reader.GetFieldValue<DateTimeOffset>(3),
            reader.GetFieldValue<DateTimeOffset>(4),
            reader.GetFieldValue<DateTimeOffset>(5),
            reader.GetFieldValue<DateTimeOffset>(6),
            reader.GetFieldValue<string[]>(7),
            string.Equals(sid, currentSessionId, StringComparison.Ordinal),
            products);
    }

    private static string? ExtractOrigin(string? redirectUri) =>
        !string.IsNullOrWhiteSpace(redirectUri) && Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri)
            ? uri.GetLeftPart(UriPartial.Authority)
            : null;

    private static string Truncate(string? value, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        var trimmed = value.Trim();
        return trimmed.Length <= maxLen ? trimmed : trimmed[..maxLen];
    }
}
