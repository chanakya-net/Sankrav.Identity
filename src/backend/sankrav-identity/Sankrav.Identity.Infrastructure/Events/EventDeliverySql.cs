namespace Sankrav.Identity.Infrastructure.Events;

internal static class EventDeliverySql
{
    public const string ClaimBatchSql = """
        WITH eligible AS (
          SELECT o.id
          FROM public.identity_event_outbox o
          WHERE o.status IN ('pending', 'in_progress')
            AND (
              (o.status = 'pending' AND o.next_attempt_at_utc <= COALESCE(@now, statement_timestamp()))
              OR (o.status = 'in_progress' AND o.lease_expires_at_utc <= COALESCE(@now, statement_timestamp()))
            )
            AND EXISTS (
              SELECT 1 FROM public.identity_feature_switches fs
              WHERE fs.name = 'event_delivery' AND fs.enabled = true
            )
            AND NOT EXISTS (
              SELECT 1 FROM public.identity_delivery_controls dc
              WHERE dc.scope_kind = 'product_events' AND dc.scope_key = o.product AND dc.enabled = false
            )
            AND NOT (o.product = ANY(@busy_products::text[]))
            AND (
              (o.priority = 1 AND o.event_delivered_at_utc IS NULL)
              OR NOT (o.product = ANY(@busy_standard_products::text[]))
            )
            AND (
              o.event_delivered_at_utc IS NULL
              OR NOT (o.product = ANY(@busy_retry_products::text[]))
            )
          ORDER BY o.priority ASC, o.next_attempt_at_utc ASC, o.stream_position ASC
          LIMIT @batch_size
          FOR UPDATE OF o SKIP LOCKED
        )
        UPDATE public.identity_event_outbox o
        SET status = 'in_progress',
            lease_id = @lease_id,
            lease_expires_at_utc = COALESCE(@now, statement_timestamp()) + @lease_duration,
            attempts = o.attempts + 1
        FROM eligible e
        WHERE o.id = e.id
        RETURNING o.id, o.product, o.stream_position, o.actor, o.event_type,
                  o.occurred_at_utc, o.payload_version, o.payload_json,
                  o.priority, o.origin_product, o.logout_scope, o.logout_sid, o.attempts,
                  o.logout_client_ids, (o.event_delivered_at_utc IS NOT NULL) AS event_already_delivered,
                  o.logout_delivered_client_ids,
                  pg_notify('identity_delivery_deadline_changed', '')
        """;

    public const string RecordResultsSql = """
        WITH results AS (
          SELECT * FROM unnest(
            @ids::uuid[],
            @statuses::text[],
            @retry_delays::interval[],
            @event_delivered_at::timestamptz[],
            @delivered_at::timestamptz[],
            @errors::text[],
            @logout_delivered_json::text[]
          ) AS r(id, status, retry_delay, event_delivered_at_utc, delivered_at_utc,
                 last_error_code, logout_delivered_json)
        )
        UPDATE public.identity_event_outbox o
        SET status = r.status,
            next_attempt_at_utc = COALESCE(@now, statement_timestamp()) + r.retry_delay,
            event_delivered_at_utc = COALESCE(r.event_delivered_at_utc, o.event_delivered_at_utc),
            delivered_at_utc = COALESCE(r.delivered_at_utc, o.delivered_at_utc),
            logout_delivered_client_ids = CASE
              WHEN r.logout_delivered_json IS NULL THEN o.logout_delivered_client_ids
              ELSE ARRAY(SELECT jsonb_array_elements_text(r.logout_delivered_json::jsonb))
            END,
            last_error_code = r.last_error_code,
            lease_id = NULL,
            lease_expires_at_utc = NULL
        FROM results r
        WHERE o.id = r.id AND o.lease_id = @lease_id
        RETURNING pg_notify('identity_delivery_deadline_changed', '')
        """;

    public const string ReconcilePausedLogoutsSql = """
        UPDATE public.identity_event_outbox o
        SET status = 'pending',
            next_attempt_at_utc = @now,
            attempts = 0,
            last_error_code = NULL
        WHERE o.status = 'logout_paused'
          AND EXISTS (
            SELECT 1
            FROM public.identity_client_registrations cr
            LEFT JOIN public.identity_delivery_controls dc
              ON dc.scope_kind = 'client_logout' AND dc.scope_key = cr.client_id
            WHERE cr.product = o.product
              AND cr.backchannel_logout_uri IS NOT NULL
              AND cr.backchannel_logout_uri <> ''
              AND COALESCE(dc.enabled, true) = true
              AND (o.logout_client_ids IS NULL OR cr.client_id = ANY(o.logout_client_ids))
              AND (o.logout_delivered_client_ids IS NULL OR NOT (cr.client_id = ANY(o.logout_delivered_client_ids)))
          )
        """;

    public const string RenewLeaseAndSaveProgressSql = """
        UPDATE public.identity_event_outbox
        SET event_delivered_at_utc = CASE
              WHEN id = ANY(@acked_ids::uuid[]) THEN COALESCE(event_delivered_at_utc, @now, statement_timestamp())
              ELSE event_delivered_at_utc
            END,
            delivered_at_utc = CASE
              WHEN id = ANY(@acked_ids::uuid[]) AND logout_scope IS NULL THEN COALESCE(delivered_at_utc, @now, statement_timestamp())
              ELSE delivered_at_utc
            END,
            status = CASE
              WHEN id = ANY(@acked_ids::uuid[]) AND logout_scope IS NULL THEN 'delivered'
              ELSE status
            END,
            lease_id = CASE
              WHEN id = ANY(@acked_ids::uuid[]) AND logout_scope IS NULL THEN NULL
              ELSE lease_id
            END,
            lease_expires_at_utc = CASE
              WHEN id = ANY(@acked_ids::uuid[]) AND logout_scope IS NULL THEN NULL
              ELSE COALESCE(@now, statement_timestamp()) + @lease_duration
            END
        WHERE lease_id = @lease_id AND status = 'in_progress'
        RETURNING pg_notify('identity_delivery_deadline_changed', '')
        """;

    public const string CleanupSql = """
        WITH dead_tombstones AS (
          DELETE FROM public.identity_session_tombstones
          WHERE ctid = ANY(ARRAY(
            SELECT ctid FROM public.identity_session_tombstones
            WHERE retain_until_utc <= @now
            ORDER BY retain_until_utc
            LIMIT @chunk_size
          ))
          RETURNING session_id
        ), dead_outbox AS (
          DELETE FROM public.identity_event_outbox
          WHERE ctid = ANY(ARRAY(
            SELECT o.ctid FROM public.identity_event_outbox o
            WHERE o.status = 'delivered'
              AND o.delivered_at_utc <= @outbox_cutoff
              AND (o.logout_sid IS NULL
                   OR NOT EXISTS (
                     SELECT 1 FROM public.identity_session_tombstones st
                     WHERE st.session_id = o.logout_sid AND st.retain_until_utc > @now
                   ))
            ORDER BY o.delivered_at_utc
            LIMIT @chunk_size
          ))
          RETURNING id
        ), dead_paused AS (
          DELETE FROM public.identity_event_outbox
          WHERE ctid = ANY(ARRAY(
            SELECT o.ctid FROM public.identity_event_outbox o
            WHERE o.status = 'logout_paused'
              AND o.event_delivered_at_utc <= @outbox_cutoff
              AND (o.logout_sid IS NULL
                   OR NOT EXISTS (
                     SELECT 1 FROM public.identity_session_tombstones st
                     WHERE st.session_id = o.logout_sid AND st.retain_until_utc > @now
                   ))
            ORDER BY o.event_delivered_at_utc
            LIMIT @chunk_size
          ))
          RETURNING id
        )
        , dead_receipts AS (
          DELETE FROM public.identity_event_applications
          WHERE event_id IN (SELECT id FROM dead_outbox UNION ALL SELECT id FROM dead_paused)
        )
        SELECT (SELECT count(*)::int FROM dead_tombstones),
               (SELECT count(*)::int FROM dead_outbox) + (SELECT count(*)::int FROM dead_paused)
        """;

    public const string LagCheckSql = """
        SELECT
          product,
          COALESCE(
            EXTRACT(EPOCH FROM (@now - MIN(occurred_at_utc) FILTER (WHERE status IN ('pending', 'in_progress')))),
            0
          )::double precision AS oldest_age_seconds,
          count(*) FILTER (WHERE status IN ('pending', 'in_progress'))::bigint AS pending_count,
          count(*) FILTER (WHERE status = 'quarantined')::bigint AS quarantined_count
        FROM public.identity_event_outbox
        WHERE status IN ('pending', 'in_progress', 'quarantined')
        GROUP BY product
        """;
}
