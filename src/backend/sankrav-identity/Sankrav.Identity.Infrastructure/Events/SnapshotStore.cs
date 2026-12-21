using System.Buffers;
using System.Text.Json;
using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class SnapshotStore(
    NpgsqlDataSource database,
    IOptions<SessionsEventsOptions> options,
    TimeProvider clock, ServiceAdmission? admission = null) : ISnapshotService
{
    // Exactly 1 DB round trip per page: if any active tombstone bound to @product lacks both a per-session
    // outbox row and a covering subject-wide revocation outbox row (e.g. manual deletion / restore gap),
    // atomically assigns and persists a REAL unique stream_position on identity_product_stream_counters +
    // identity_event_outbox so cursor positions are strictly unique and never reused by later events.
    // Normal reads (including after SignOutEverywhere / Disable / Close) have 0 orphans and take 0 write locks.
    internal const string SnapshotPageSql = $"""
        WITH {ServiceAdmission.Status}, missing_tombstones AS MATERIALIZED (
          SELECT
            t.session_id,
            t.actor,
            t.revoked_at_utc,
            row_number() OVER (ORDER BY t.revoked_at_utc ASC, t.session_id ASC) AS seq
          FROM public.identity_session_tombstones t
          WHERE t.retain_until_utc > @now AND EXISTS(SELECT FROM current_service)
            AND EXISTS (
              SELECT 1 FROM public.identity_session_client_bindings b
              WHERE b.product = @product AND b.session_id = t.session_id
            )
            AND NOT EXISTS (
              SELECT 1 FROM public.identity_event_outbox o2
              WHERE o2.product = @product AND o2.logout_sid = t.session_id
            )
            AND NOT EXISTS (
              SELECT 1 FROM public.identity_event_outbox o3
              WHERE o3.product = @product
                AND o3.actor = t.actor
                AND o3.event_type IN ('SecurityRevisionChanged', 'AccountDisabled', 'AccountClosed')
                AND o3.occurred_at_utc >= t.revoked_at_utc
            )
        ), orphan_count AS MATERIALIZED (
          SELECT count(*)::bigint AS cnt FROM missing_tombstones
        ), bumped_counter AS (
          INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
          SELECT @product, oc.cnt, @now
          FROM orphan_count oc
          WHERE oc.cnt > 0
          ON CONFLICT (product) DO UPDATE
          SET last_position = public.identity_product_stream_counters.last_position + EXCLUDED.last_position,
              updated_at_utc = EXCLUDED.updated_at_utc
          RETURNING last_position - (SELECT cnt FROM orphan_count) AS base_position
        ), repaired_outbox AS (
          INSERT INTO public.identity_event_outbox
            (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
             payload_json, priority, origin_product, logout_scope, logout_sid, logout_client_ids,
             status, attempts, next_attempt_at_utc, event_delivered_at_utc, delivered_at_utc, last_error_code)
          SELECT
            gen_random_uuid(), @product, bc.base_position + mt.seq, mt.actor, 'SessionRevoked', mt.revoked_at_utc, 1,
            json_build_object('sid', mt.session_id)::text, 1, NULL, NULL, mt.session_id, NULL,
            'delivered', 0, @now, @now, @now, 'tombstone_repaired'
          FROM missing_tombstones mt
          CROSS JOIN bumped_counter bc
          ON CONFLICT (product, logout_sid) WHERE last_error_code = 'tombstone_repaired' AND logout_sid IS NOT NULL DO NOTHING
          RETURNING stream_position, actor, logout_sid
        ), existing_page AS (
          SELECT
            o.stream_position AS position,
            o.actor,
            u.security_revision,
            (u."Status" = 'active' AND (l.state IS NULL OR l.state = 'active')) AS active,
            u.contact_version,
            CASE
              WHEN o.event_type = 'SessionRevoked' THEN COALESCE(t.session_id, o.logout_sid)
              ELSE NULL
            END AS revoked_sid
          FROM public.identity_event_outbox o
          JOIN public."AspNetUsers" u ON u."Id" = o.actor
          LEFT JOIN public.identity_product_links l
            ON l.product = o.product AND l.actor = o.actor
          LEFT JOIN public.identity_session_tombstones t
            ON o.event_type = 'SessionRevoked' AND t.session_id = o.logout_sid
          WHERE o.product = @product AND EXISTS(SELECT FROM current_service)
            AND o.stream_position > @after
          ORDER BY o.stream_position ASC
          LIMIT @page_limit
        ), repaired_page AS (
          SELECT
            ro.stream_position AS position,
            ro.actor,
            u.security_revision,
            (u."Status" = 'active' AND (l.state IS NULL OR l.state = 'active')) AS active,
            u.contact_version,
            ro.logout_sid AS revoked_sid
          FROM repaired_outbox ro
          JOIN public."AspNetUsers" u ON u."Id" = ro.actor
          LEFT JOIN public.identity_product_links l
            ON l.product = @product AND l.actor = ro.actor
          WHERE ro.stream_position > @after
        ), repair_conflict AS (
          SELECT 1
          FROM orphan_count oc
          WHERE oc.cnt > 0
            AND (SELECT count(*)::bigint FROM repaired_outbox) < oc.cnt
        ), combined AS (
          SELECT position, actor, security_revision, active, contact_version, revoked_sid FROM existing_page
          UNION ALL
          SELECT position, actor, security_revision, active, contact_version, revoked_sid FROM repaired_page
          UNION ALL
          SELECT -1::bigint, '00000000-0000-0000-0000-000000000000'::uuid, 0::bigint, false, 0::bigint, NULL::varchar(128)
          FROM repair_conflict
        )
        SELECT position, actor, security_revision, active, contact_version, revoked_sid
        FROM combined
        ORDER BY position ASC
        LIMIT @page_limit
        """;

    public async Task<ErrorOr<int>> WriteSnapshotAsync(
        string product,
        long afterPosition,
        int limit,
        IBufferWriter<byte> destination,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var maxLimit = Math.Clamp(options.Value.SnapshotPageLimit, 1, Profile.PageLimit);
        if (string.IsNullOrWhiteSpace(product) || afterPosition < 0 || limit < 1)
        {
            return Errors.Events.InvalidRequest;
        }

        if (limit > maxLimit)
        {
            return Errors.Events.BatchLimitExceeded;
        }

        var normalizedProduct = product.Trim().ToLowerInvariant();
        try
        {
            for (var attempt = 0; attempt < 4; attempt++)
            {
                await using var cmd = database.CreateCommand(SnapshotPageSql);
                ServiceAdmission.Bind(cmd, admission);
                cmd.Parameters.AddWithValue("product", normalizedProduct);
                cmd.Parameters.AddWithValue("after", afterPosition);
                cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
                cmd.Parameters.AddWithValue("page_limit", limit + 1);

                await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
                var hasFirst = await reader.ReadAsync(cancellationToken);
                if (hasFirst && reader.GetInt64(0) < 0)
                {
                    // Another concurrent snapshot request committed the missing tombstone repairs while
                    // this statement held an older READ COMMITTED snapshot. Re-read with a fresh snapshot.
                    continue;
                }

                return await WriteSnapshotJsonAsync(destination, reader, hasFirst, limit, cancellationToken);
            }

            return Errors.Events.ServiceUnavailable;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    private static async Task<int> WriteSnapshotJsonAsync(
        IBufferWriter<byte> destination,
        NpgsqlDataReader reader,
        bool hasFirst,
        int limit,
        CancellationToken cancellationToken)
    {
        using var writer = new Utf8JsonWriter(destination);
        writer.WriteStartObject();
        writer.WriteStartArray("items");

        var written = 0;
        long lastWrittenPosition = 0;
        var hasMore = false;

        var hasRow = hasFirst;
        while (hasRow)
        {
            if (written >= limit)
            {
                hasMore = true;
                break;
            }

            lastWrittenPosition = WriteChangeRow(writer, reader);
            written++;
            hasRow = await reader.ReadAsync(cancellationToken);
        }

        writer.WriteEndArray();
        if (hasMore && lastWrittenPosition > 0)
        {
            writer.WriteNumber("nextKey", lastWrittenPosition);
        }

        writer.WriteEndObject();
        writer.Flush();
        return written;
    }

    private static long WriteChangeRow(Utf8JsonWriter writer, NpgsqlDataReader reader)
    {
        var position = reader.GetInt64(0);
        var sub = reader.GetGuid(1).ToString("D");
        var revision = reader.GetInt64(2);
        var active = reader.GetBoolean(3);
        var contactVersion = reader.GetInt64(4);
        var revokedSid = reader.IsDBNull(5) ? null : reader.GetString(5);

        writer.WriteStartObject();
        writer.WriteNumber("position", position);
        writer.WriteString("sub", sub);
        writer.WriteNumber("revision", revision);
        writer.WriteBoolean("active", active);
        writer.WriteNumber("contactVersion", contactVersion);
        if (!string.IsNullOrEmpty(revokedSid))
        {
            writer.WriteString("revokedSid", revokedSid);
        }

        writer.WriteEndObject();
        return position;
    }
}
