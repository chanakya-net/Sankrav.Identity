using ErrorOr;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Events;

public sealed class EventOutboxAdminStore(
    NpgsqlDataSource database,
    TimeProvider clock) : IEventOutboxAdminService
{
    internal const string ReplaySql = """
        WITH candidates AS MATERIALIZED (
          SELECT id, stream_position, status, lease_id, origin_product FROM public.identity_event_outbox
          WHERE product=@product AND stream_position>=@from_position
            AND (@to_position IS NULL OR stream_position<=@to_position)
          ORDER BY stream_position LIMIT 501 FOR UPDATE
        ), eligible AS (
          SELECT count(*) AS total FROM candidates
          HAVING count(*) BETWEEN 1 AND 500
            AND count(*) = coalesce(@to_position,max(stream_position))-@from_position+1
            AND bool_and(status IN ('delivered','quarantined') AND lease_id IS NULL AND origin_product IS DISTINCT FROM @product)
        ), requeued AS (
          UPDATE public.identity_event_outbox
          SET status = 'pending',
              attempts = 0,
              next_attempt_at_utc = @now,
              lease_id = NULL,
              lease_expires_at_utc = NULL,
              event_delivered_at_utc = NULL,
              logout_delivered_client_ids = NULL,
              last_error_code = 'operator_replay'
          WHERE id IN (SELECT id FROM candidates CROSS JOIN eligible)
          RETURNING id
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'event_replay', @audit_outcome, @now FROM eligible
        )
        SELECT c.cnt
        FROM (SELECT count(*)::int AS cnt FROM requeued) c
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1') WHERE c.cnt > 0
        ) _notify ON true
        """;

    internal const string UpsertControlSql = """
        WITH eligible AS MATERIALIZED (
          SELECT client_id FROM public.identity_client_registrations
          WHERE (@scope_kind='product_events' AND product=@scope_key)
             OR (@scope_kind='client_logout' AND client_id=@scope_key AND backchannel_logout_uri IS NOT NULL)
          ORDER BY client_id LIMIT 1 FOR SHARE
        ), upserted AS (
          INSERT INTO public.identity_delivery_controls
            (scope_kind, scope_key, enabled, updated_by, updated_at_utc, reason)
          SELECT @scope_kind, @scope_key, @enabled, @actor, @now, @reason FROM eligible
          ON CONFLICT (scope_kind, scope_key) DO UPDATE
          SET enabled = EXCLUDED.enabled,
              updated_by = EXCLUDED.updated_by,
              updated_at_utc = EXCLUDED.updated_at_utc,
              reason = EXCLUDED.reason
          RETURNING scope_kind, scope_key, enabled, updated_by, updated_at_utc, reason
        ), resumed_logouts AS (
          UPDATE public.identity_event_outbox
          SET status = 'pending',
              next_attempt_at_utc = @now,
              attempts = 0,
              last_error_code = NULL
          WHERE status = 'logout_paused'
            AND EXISTS (SELECT 1 FROM upserted)
            AND @scope_kind = 'client_logout'
            AND @enabled
            AND (logout_client_ids IS NULL OR @scope_key = ANY(logout_client_ids))
            AND (logout_delivered_client_ids IS NULL OR NOT (@scope_key = ANY(logout_delivered_client_ids)))
          RETURNING id
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'delivery_control', @audit_outcome, @now FROM upserted
        )
        SELECT scope_kind, scope_key, enabled, updated_by, updated_at_utc, reason
        FROM upserted
        CROSS JOIN LATERAL pg_notify('identity_client_registry_changed', scope_key)
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', 'control_changed') WHERE enabled
        ) _notify_ready ON true
        """;

    internal const string ListControlsSql = """
        SELECT scope_kind, scope_key, enabled, updated_by, updated_at_utc, reason
        FROM public.identity_delivery_controls
        ORDER BY scope_kind, scope_key
        """;

    public async Task<ErrorOr<ReplayResult>> ReplayAsync(
        string product,
        long fromPosition,
        long? toPosition,
        string actor,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(product)
            || fromPosition < 1
            || (toPosition.HasValue && (toPosition.Value < fromPosition || toPosition.Value - fromPosition >= 500))
            || string.IsNullOrWhiteSpace(actor))
        {
            return Errors.Events.ReplayRangeInvalid;
        }

        var normalizedProduct = product.Trim().ToLowerInvariant();
        var toLabel = toPosition?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "head";
        var outcome = $"replay:{normalizedProduct}:{fromPosition}:{toLabel}:{actor.Trim()}";
        if (outcome.Length > 120)
        {
            outcome = outcome[..120];
        }

        try
        {
            await using var cmd = database.CreateCommand(ReplaySql);
            cmd.Parameters.AddWithValue("product", normalizedProduct);
            cmd.Parameters.AddWithValue("from_position", fromPosition);
            cmd.Parameters.AddWithValue("to_position", NpgsqlDbType.Bigint, (object?)toPosition ?? DBNull.Value);
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            cmd.Parameters.AddWithValue("audit_outcome", outcome);
            var scalar = await cmd.ExecuteScalarAsync(cancellationToken);
            var count = scalar is int i ? i : Convert.ToInt32(scalar, System.Globalization.CultureInfo.InvariantCulture);
            return count > 0 ? new ReplayResult(normalizedProduct, fromPosition, toPosition, count) : Errors.Events.ReplayRangeInvalid;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    public async Task<ErrorOr<DeliveryControlRecord>> SetDeliveryControlAsync(
        string scopeKind,
        string scopeKey,
        bool enabled,
        string actor,
        string reason,
        CancellationToken cancellationToken)
    {
        var normalizedKind = scopeKind?.Trim().ToLowerInvariant() ?? string.Empty;
        var normalizedKey = scopeKey?.Trim() ?? string.Empty;
        if ((normalizedKind != DeliveryControlScopes.ProductEvents && normalizedKind != DeliveryControlScopes.ClientLogout)
            || string.IsNullOrWhiteSpace(normalizedKey)
            || normalizedKey.Length > 128
            || string.IsNullOrWhiteSpace(actor)
            || string.IsNullOrWhiteSpace(reason))
        {
            return Errors.Events.DeliveryControlInvalid;
        }

        if (normalizedKind == DeliveryControlScopes.ProductEvents)
        {
            normalizedKey = normalizedKey.ToLowerInvariant();
        }

        var safeReason = reason.Trim();
        if (safeReason.Length > 300)
        {
            safeReason = safeReason[..300];
        }

        var outcome = $"{normalizedKind}:{normalizedKey}:{(enabled ? "on" : "off")}:{actor.Trim()}";
        if (outcome.Length > 120)
        {
            outcome = outcome[..120];
        }

        try
        {
            await using var cmd = database.CreateCommand(UpsertControlSql);
            cmd.Parameters.AddWithValue("scope_kind", normalizedKind);
            cmd.Parameters.AddWithValue("scope_key", normalizedKey);
            cmd.Parameters.AddWithValue("enabled", enabled);
            cmd.Parameters.AddWithValue("actor", actor.Trim().Length > 120 ? actor.Trim()[..120] : actor.Trim());
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            cmd.Parameters.AddWithValue("reason", safeReason);
            cmd.Parameters.AddWithValue("audit_outcome", outcome);

            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return Errors.Events.DeliveryControlInvalid;
            }
            return new DeliveryControlRecord(
                reader.GetString(0),
                reader.GetString(1),
                reader.GetBoolean(2),
                reader.GetString(3),
                reader.GetFieldValue<DateTimeOffset>(4),
                reader.GetString(5));
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    public async Task<ErrorOr<IReadOnlyList<DeliveryControlRecord>>> ListDeliveryControlsAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            await using var cmd = database.CreateCommand(ListControlsSql);
            var list = new List<DeliveryControlRecord>();
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                list.Add(new DeliveryControlRecord(
                    reader.GetString(0),
                    reader.GetString(1),
                    reader.GetBoolean(2),
                    reader.GetString(3),
                    reader.GetFieldValue<DateTimeOffset>(4),
                    reader.GetString(5)));
            }

            return list;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }
}
