using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Infrastructure.Portal;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class SessionExpirySweeper(
    NpgsqlDataSource database,
    IOptions<SessionsEventsOptions> options,
    TimeProvider clock) : ISessionExpirySweeper
{
    // Exactly 1 DB round trip per bounded chunk using partial index ix_identity_provider_sessions_active_expiry.
    // Locks AspNetUsers + session rows via FOR UPDATE OF u, ps SKIP LOCKED BEFORE applying LIMIT @batch_size so
    // a locked user holding many old expired sessions never stalls the sweep and cannot deadlock with SignOutEverywhere.
    internal const string ExpireDueSessionsSql = $"""
        WITH natural_due AS MATERIALIZED (
          SELECT ps.ctid AS row_ctid
          FROM public.identity_provider_sessions ps
          JOIN public."AspNetUsers" u ON u."Id" = ps.actor
          WHERE ps.revoked_at_utc IS NULL
            AND LEAST(ps.idle_expires_at_utc, ps.absolute_expires_at_utc) <= @now
          ORDER BY LEAST(ps.idle_expires_at_utc, ps.absolute_expires_at_utc) ASC
          LIMIT @batch_size
          FOR UPDATE OF u, ps SKIP LOCKED
        ), policy_due AS MATERIALIZED (
          SELECT ps.ctid AS row_ctid
          FROM public.identity_provider_sessions ps
          JOIN public."AspNetUsers" u ON u."Id" = ps.actor
          WHERE ps.revoked_at_utc IS NULL
            AND LEAST(ps.idle_expires_at_utc, ps.absolute_expires_at_utc) > @now
            -- Only sessions created before the next generation could have inherited an older, stricter policy.
            AND ps.created_at_utc <= (
              SELECT max(least(next_generation, @now - make_interval(hours => max_age_hours)))
              FROM (SELECT max_age_hours, lead(effective_at) OVER (ORDER BY effective_at,generation) AS next_generation
                    FROM public.identity_session_lifetime_policy) history)
            AND ({SessionLifetimePolicySql.Expiry}) <= @now
          ORDER BY ps.created_at_utc
          LIMIT (@batch_size - (SELECT count(*) FROM natural_due))
          FOR UPDATE OF u, ps SKIP LOCKED
        ), due AS (
          SELECT row_ctid FROM natural_due UNION ALL SELECT row_ctid FROM policy_due
        ), revoked AS (
          UPDATE public.identity_provider_sessions ps
          SET revoked_at_utc = @now,
              revocation_reason = 'expired'
          WHERE ps.ctid = ANY(ARRAY(SELECT row_ctid FROM due))
            AND ps.revoked_at_utc IS NULL
          RETURNING ps.session_id, ps.actor, ps.security_revision
        ), tombstones AS (
          INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
          SELECT r.session_id, r.actor, @now, @retain_until
          FROM revoked r
          ON CONFLICT (session_id) DO NOTHING
        ), revoked_bindings AS (
          UPDATE public.identity_session_client_bindings b
          SET revoked_at_utc = COALESCE(b.revoked_at_utc, @now)
          WHERE b.session_id = ANY(ARRAY(SELECT session_id FROM revoked))
            AND b.revoked_at_utc IS NULL
          RETURNING b.session_id, b.subject AS actor, b.product, b.client_id, b.logout_delivery_needed
        ), product_sessions AS MATERIALIZED (
          SELECT
            rb.product,
            rb.session_id,
            rb.actor,
            COALESCE(array_agg(DISTINCT rb.client_id) FILTER (WHERE rb.logout_delivery_needed), ARRAY[]::text[]) AS client_ids,
            row_number() OVER (PARTITION BY rb.product ORDER BY rb.session_id) AS seq
          FROM revoked_bindings rb
          WHERE rb.product <> ''
          GROUP BY rb.product, rb.session_id, rb.actor
        ), product_counts AS MATERIALIZED (
          SELECT product, count(*)::bigint AS cnt
          FROM product_sessions
          GROUP BY product
          ORDER BY product
        ), bumped_counters AS (
          INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
          SELECT pc.product, pc.cnt, @now
          FROM product_counts pc
          ON CONFLICT (product) DO UPDATE
          SET last_position = public.identity_product_stream_counters.last_position + EXCLUDED.last_position,
              updated_at_utc = EXCLUDED.updated_at_utc
          RETURNING product, last_position
        ), counter_bases AS (
          SELECT bc.product, bc.last_position - pc.cnt AS base_position
          FROM bumped_counters bc
          JOIN product_counts pc ON pc.product = bc.product
        ), outbox_rows AS (
          INSERT INTO public.identity_event_outbox
            (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
             payload_json, priority, origin_product, logout_scope, logout_sid, logout_client_ids,
             status, attempts, next_attempt_at_utc)
          SELECT
            gen_random_uuid(), ps.product, cb.base_position + ps.seq, ps.actor, 'SessionRevoked', @now, 1,
            json_build_object('sid', ps.session_id)::text, 1, NULL, 'session', ps.session_id, ps.client_ids,
            'pending', 0, @now
          FROM product_sessions ps
          JOIN counter_bases cb ON cb.product = ps.product
          RETURNING id
        ), ev AS (
          INSERT INTO public.account_event (actor, event_type, revision, recorded)
          SELECT actor, 'SessionRevoked', security_revision, @now FROM revoked
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT actor, 'session', 'expired', @now FROM revoked
        )
        SELECT (SELECT count(*)::int FROM revoked)
        FROM (SELECT 1) _anchor
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1')
          WHERE EXISTS (SELECT 1 FROM outbox_rows)
        ) _notify ON true
        """;

    public async Task<ErrorOr<int>> ExpireDueSessionsAsync(CancellationToken cancellationToken)
    {
        var cfg = options.Value;
        var now = clock.GetUtcNow();
        var batchSize = Math.Clamp(cfg.SessionExpirySweepBatchSize, 1, 500);
        try
        {
            return await EventOutboxSql.ExecuteWithDeadlockRetryAsync(
                async () =>
                {
                    await using var cmd = database.CreateCommand(ExpireDueSessionsSql);
                    cmd.Parameters.AddWithValue("now", now);
                    cmd.Parameters.AddWithValue("retain_until", now.Add(cfg.TombstoneRetention));
                    cmd.Parameters.AddWithValue("batch_size", batchSize);
                    var scalar = await cmd.ExecuteScalarAsync(cancellationToken);
                    return scalar is int n ? n : Convert.ToInt32(scalar, System.Globalization.CultureInfo.InvariantCulture);
                },
                cancellationToken);
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }
}
