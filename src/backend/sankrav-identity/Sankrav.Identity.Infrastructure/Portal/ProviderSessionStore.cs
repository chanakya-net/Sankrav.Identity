using System.Text.Json;
using System.Text.Json.Serialization;
using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Portal;

internal sealed record BoundClientRowDto(
    string ClientId,
    string Product,
    string DisplayName,
    string? PrimaryRedirect,
    DateTimeOffset LastIssuedAtUtc,
    bool Revoked);

internal sealed record ProductLinkRowDto(
    string Product,
    string State,
    DateTimeOffset LinkedAtUtc,
    bool ProtectedHistory,
    int PendingDeliveries,
    string? DisplayName);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(BoundClientRowDto[]))]
[JsonSerializable(typeof(ProductLinkRowDto[]))]
internal sealed partial class SessionStoreJsonContext : JsonSerializerContext;

internal sealed class ProviderSessionStore(
    NpgsqlDataSource database,
    CredentialWriter credentials,
    IClientRegistryReader registry,
    IOptions<PortalOptions> portalOptions,
    TimeProvider clock,
    IOptions<SessionsEventsOptions>? eventsOptions = null) : ISessionService
{
    private TimeSpan TombstoneRetention =>
        (eventsOptions?.Value ?? new SessionsEventsOptions()).TombstoneRetention;
    internal const string CreateSessionSql = $"""
        WITH saved AS (
          INSERT INTO public.identity_provider_sessions AS ps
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
          WHERE ps.actor = EXCLUDED.actor
            AND ps.revoked_at_utc IS NULL
            AND ps.idle_expires_at_utc > @now
            AND ps.absolute_expires_at_utc > @now
            AND ({SessionLifetimePolicySql.Expiry}) > @now
          RETURNING session_id
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT @actor, 'session', 'created:' || @mode, @now FROM saved
        )
        SELECT EXISTS(SELECT 1 FROM saved)
        """;

    internal const string UpgradeSessionSql = $"""
        UPDATE public.identity_provider_sessions ps
        SET auth_time_utc = @now,
            amr = @amr,
            security_revision = @rev,
            last_seen_at_utc = @now
        WHERE session_id = @sid AND actor = @actor AND revoked_at_utc IS NULL
          AND absolute_expires_at_utc > @now AND idle_expires_at_utc > @now
          AND ({SessionLifetimePolicySql.Expiry}) > @now
        """;

    internal const string GetDevicesKeysetSql = $"""
        SELECT ps.session_id, ps.mode, ps.device_label, ps.auth_time_utc, ps.last_seen_at_utc,
          LEAST(ps.idle_expires_at_utc, ({SessionLifetimePolicySql.Expiry})),
          LEAST(ps.absolute_expires_at_utc, ({SessionLifetimePolicySql.Expiry})), ps.amr,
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
          ), '[]'::json)::text AS bindings_json,
          COALESCE((
            SELECT json_agg(json_build_object(
              'product', l.product,
              'state', l.state,
              'linkedAtUtc', l.linked_at_utc,
              'protectedHistory', l.protected_history,
              'displayName', COALESCE(
                (SELECT cr.display_name FROM public.identity_client_registrations cr
                 WHERE cr.product = l.product ORDER BY cr.client_id LIMIT 1),
                l.product),
              'pendingDeliveries', (
                SELECT count(*)::int FROM public.identity_event_outbox o
                WHERE o.actor = l.actor AND o.product = l.product AND o.status IN ('pending', 'in_progress')
              )
            ) ORDER BY l.product)
            FROM public.identity_product_links l
            WHERE l.actor = @actor AND l.state = 'active'
          ), '[]'::json)::text AS links_json
        FROM public.identity_provider_sessions ps
        WHERE ps.actor = @actor
          AND ps.revoked_at_utc IS NULL
          AND ps.idle_expires_at_utc > @now
          AND ps.absolute_expires_at_utc > @now
          AND ({SessionLifetimePolicySql.Expiry}) > @now
          AND (@cursor_time IS NULL OR (ps.last_seen_at_utc, ps.session_id) < (@cursor_time, @cursor_sid))
        ORDER BY ps.last_seen_at_utc DESC, ps.session_id DESC
        LIMIT @page_limit
        """;

    internal const string SignOutOneSessionSql = """
        WITH subject_lock AS (
          SELECT u."Id" AS actor
          FROM public."AspNetUsers" u
          WHERE u."Id" = @actor
          FOR UPDATE OF u
        ), revoked_session AS (
          UPDATE public.identity_provider_sessions ps
          SET revoked_at_utc = @now, revocation_reason = @reason
          FROM subject_lock sl
          WHERE ps.session_id = @sid AND ps.actor = sl.actor AND ps.revoked_at_utc IS NULL
            AND (@origin_client IS NULL OR EXISTS (
              SELECT 1 FROM public.identity_session_client_bindings b
              JOIN public.identity_client_registrations r ON r.client_id=b.client_id AND r.product=b.product
              WHERE b.session_id=ps.session_id AND b.subject=ps.actor AND b.product=@origin_product
                AND b.client_id=@origin_client AND b.revoked_at_utc IS NULL AND NOT r.disabled
              FOR UPDATE OF b))
          RETURNING ps.session_id, ps.actor, ps.security_revision
        ), tombstone AS (
          INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
          SELECT rs.session_id, rs.actor, @now, @retain_until
          FROM revoked_session rs
          ON CONFLICT (session_id) DO NOTHING
        ), revoked_bindings AS (
          UPDATE public.identity_session_client_bindings b
          SET revoked_at_utc = COALESCE(b.revoked_at_utc, @now)
          FROM revoked_session rs
          WHERE b.subject = rs.actor AND b.session_id = rs.session_id AND b.revoked_at_utc IS NULL
          RETURNING b.product, b.client_id, b.logout_delivery_needed
        ), affected_products AS MATERIALIZED (
          SELECT DISTINCT rb.product
          FROM revoked_bindings rb
          WHERE rb.product <> ''
          ORDER BY rb.product
        ), bumped_counters AS (
          INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
          SELECT ap.product, 1, @now
          FROM affected_products ap
          ON CONFLICT (product) DO UPDATE
          SET last_position = public.identity_product_stream_counters.last_position + 1,
              updated_at_utc = EXCLUDED.updated_at_utc
          RETURNING product, last_position
        ), outbox_rows AS (
          INSERT INTO public.identity_event_outbox
            (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
             payload_json, priority, origin_product, logout_scope, logout_sid, logout_client_ids,
             status, attempts, next_attempt_at_utc, event_delivered_at_utc, delivered_at_utc, last_error_code)
          SELECT
            gen_random_uuid(), bc.product, bc.last_position, rs.actor, 'SessionRevoked', @now, 1,
            json_build_object('sid', rs.session_id)::text, 1, @origin_product,
            CASE WHEN @origin_product IS NOT NULL AND bc.product = @origin_product THEN NULL ELSE 'session' END,
            rs.session_id,
            CASE WHEN @origin_product IS NOT NULL AND bc.product = @origin_product THEN NULL ELSE COALESCE(
              (SELECT array_agg(DISTINCT rb.client_id) FROM revoked_bindings rb
               WHERE rb.product = bc.product AND rb.logout_delivery_needed),
              ARRAY[]::text[]) END,
            CASE WHEN @origin_product IS NOT NULL AND bc.product = @origin_product THEN 'delivered' ELSE 'pending' END,
            0, @now,
            CASE WHEN @origin_product IS NOT NULL AND bc.product = @origin_product THEN @now ELSE NULL END,
            CASE WHEN @origin_product IS NOT NULL AND bc.product = @origin_product THEN @now ELSE NULL END,
            CASE WHEN @origin_product IS NOT NULL AND bc.product = @origin_product THEN 'origin_excluded' ELSE NULL END
          FROM revoked_session rs
          CROSS JOIN bumped_counters bc
          RETURNING id, status
        ), ev AS (
          INSERT INTO public.account_event (actor, event_type, revision, recorded)
          SELECT actor, 'SessionRevoked', security_revision, @now FROM revoked_session
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT actor, 'session', @reason, @now FROM revoked_session
        )
        SELECT EXISTS(SELECT 1 FROM revoked_session), ARRAY(SELECT id FROM outbox_rows ORDER BY id)
        FROM (SELECT 1) _anchor
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1')
          WHERE EXISTS (SELECT 1 FROM outbox_rows WHERE status = 'pending')
        ) _notify ON true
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
            IReadOnlyList<ProductLinkSummary> productLinks = [];
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                if (rows.Count == 0)
                {
                    productLinks = ParseProductLinks(reader.GetString(9));
                }

                rows.Add(ReadDeviceSession(reader, currentSessionId));
            }

            var hasMore = rows.Count > pageSize;
            var page = hasMore ? rows.Take(pageSize).ToArray() : rows.ToArray();
            var nextTime = hasMore && page.Length > 0 ? page[^1].LastSeenAtUtc : (DateTimeOffset?)null;
            var nextSid = hasMore && page.Length > 0 ? page[^1].SessionId : null;
            return new DevicesSnapshot(page, nextTime, nextSid, productLinks);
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
        CancellationToken ct,
        string? originProduct = null, string? originClient = null)
    {
        var now = clock.GetUtcNow();
        try
        {
            var revoked = await EventOutboxSql.ExecuteWithDeadlockRetryAsync(
                async () =>
                {
                    await using var cmd = database.CreateCommand(SignOutOneSessionSql);
                    cmd.Parameters.AddWithValue("retain_until", now.Add(TombstoneRetention));
                    BindRevocation(cmd, accountId, targetSessionId, reason, now, originProduct);
                    cmd.Parameters["origin_client"].Value = (object?)originClient ?? DBNull.Value;
                    return await cmd.ExecuteScalarAsync(ct) is true;
                },
                ct);
            return revoked ? Result.Success : Errors.Portal.SessionNotFound;
        }
        catch (NpgsqlException)
        {
            return Errors.Portal.SessionsUnavailable;
        }
    }

    internal static void BindRevocation(
        NpgsqlCommand cmd,
        Guid accountId,
        string targetSessionId,
        string reason,
        DateTimeOffset now,
        string? originProduct)
    {
        cmd.Parameters.AddWithValue("sid", targetSessionId);
        cmd.Parameters.AddWithValue("actor", accountId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("reason", Truncate(reason, 64));
        cmd.Parameters.AddWithValue("origin_client", NpgsqlDbType.Varchar, DBNull.Value);
        cmd.Parameters.AddWithValue(
            "origin_product",
            NpgsqlDbType.Varchar,
            string.IsNullOrWhiteSpace(originProduct) ? DBNull.Value : originProduct.Trim().ToLowerInvariant());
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

    private static ProductLinkSummary[] ParseProductLinks(string json)
    {
        var raw = JsonSerializer.Deserialize(json, SessionStoreJsonContext.Default.ProductLinkRowDtoArray) ?? [];
        return raw.Select(r => new ProductLinkSummary(
            r.Product,
            r.State,
            r.LinkedAtUtc,
            r.ProtectedHistory,
            r.PendingDeliveries,
            r.DisplayName)).ToArray();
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
