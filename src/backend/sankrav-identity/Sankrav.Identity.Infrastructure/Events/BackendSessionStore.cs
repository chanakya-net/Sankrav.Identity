using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class BackendSessionStore(
    NpgsqlDataSource database,
    IOptions<SessionsEventsOptions> options,
    TimeProvider clock) : IBackendSessionService
{
    // Exactly 1 DB round trip: verifies caller owns a binding on (product, sid, sub), revokes central session,
    // writes tombstone, revokes all bindings, emits SessionRevoked ONLY to OTHER bound products, audits & notifies.
    internal const string TerminateSql = """
        WITH subject_lock AS (
          SELECT u."Id" AS actor
          FROM public."AspNetUsers" u
          WHERE u."Id" = @actor
          FOR UPDATE OF u
        ), caller_binding AS (
          SELECT b.session_id, b.subject
          FROM public.identity_session_client_bindings b
          JOIN subject_lock sl ON sl.actor = b.subject
          LEFT JOIN public.identity_product_links l
            ON l.product = @origin_product AND l.actor = b.subject
          WHERE b.product = @origin_product
            AND b.session_id = @sid
            AND b.subject = @actor
            AND (l.state IS NULL OR l.state = 'active')
            AND (
              b.revoked_at_utc IS NULL
              OR EXISTS (
                SELECT 1 FROM public.identity_provider_sessions ps2
                WHERE ps2.session_id = b.session_id
                  AND ps2.actor = b.subject
                  AND ps2.revoked_at_utc IS NOT NULL
              )
            )
          LIMIT 1
        ), revoked_session AS (
          UPDATE public.identity_provider_sessions ps
          SET revoked_at_utc = @now,
              revocation_reason = 'backend_terminate'
          FROM caller_binding cb
          WHERE ps.session_id = cb.session_id
            AND ps.actor = cb.subject
            AND ps.revoked_at_utc IS NULL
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
          WHERE b.subject = rs.actor
            AND b.session_id = rs.session_id
            AND b.revoked_at_utc IS NULL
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
            CASE WHEN bc.product = @origin_product THEN NULL ELSE 'session' END,
            rs.session_id,
            CASE WHEN bc.product = @origin_product THEN NULL ELSE COALESCE(
              (SELECT array_agg(DISTINCT rb.client_id) FROM revoked_bindings rb
               WHERE rb.product = bc.product AND rb.logout_delivery_needed),
              ARRAY[]::text[]) END,
            CASE WHEN bc.product = @origin_product THEN 'delivered' ELSE 'pending' END,
            0, @now,
            CASE WHEN bc.product = @origin_product THEN @now ELSE NULL END,
            CASE WHEN bc.product = @origin_product THEN @now ELSE NULL END,
            CASE WHEN bc.product = @origin_product THEN 'origin_excluded' ELSE NULL END
          FROM revoked_session rs
          CROSS JOIN bumped_counters bc
          RETURNING id, status
        ), ev AS (
          INSERT INTO public.account_event (actor, event_type, revision, recorded)
          SELECT actor, 'SessionRevoked', security_revision, @now FROM revoked_session
        ), audit_ok AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT cb.subject, 'session', @audit_ok, @now
          FROM caller_binding cb
        ), audit_denied AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT
            CASE WHEN EXISTS (SELECT 1 FROM public."AspNetUsers" WHERE "Id" = @actor) THEN @actor ELSE NULL END,
            'session', @audit_denied, @now
          WHERE NOT EXISTS (SELECT 1 FROM caller_binding)
        )
        SELECT EXISTS(SELECT 1 FROM caller_binding)
        FROM (SELECT 1) _anchor
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1')
          WHERE EXISTS (SELECT 1 FROM outbox_rows WHERE status = 'pending')
        ) _notify ON true
        """;

    public async Task<ErrorOr<Success>> TerminateAsync(
        string product,
        Binding binding,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (string.IsNullOrWhiteSpace(product)
            || string.IsNullOrWhiteSpace(binding.Sid) || binding.Sid.Length > 128
            || string.IsNullOrWhiteSpace(binding.Sub) || binding.Sub.Length > 128
            || !Guid.TryParse(binding.Sub, out var actorId))
        {
            return Errors.Events.InvalidRequest;
        }

        var normalizedProduct = product.Trim().ToLowerInvariant();
        var now = clock.GetUtcNow();
        try
        {
            var terminated = await EventOutboxSql.ExecuteWithDeadlockRetryAsync(
                async () =>
                {
                    await using var cmd = database.CreateCommand(TerminateSql);
                    cmd.Parameters.AddWithValue("origin_product", normalizedProduct);
                    cmd.Parameters.AddWithValue("sid", binding.Sid);
                    cmd.Parameters.AddWithValue("actor", actorId);
                    cmd.Parameters.AddWithValue("now", now);
                    cmd.Parameters.AddWithValue("retain_until", now.Add(options.Value.TombstoneRetention));
                    cmd.Parameters.AddWithValue("audit_ok", $"backend_terminate:{normalizedProduct}");
                    cmd.Parameters.AddWithValue("audit_denied", $"backend_terminate_denied:{normalizedProduct}");
                    return await cmd.ExecuteScalarAsync(cancellationToken) is true;
                },
                cancellationToken);

            return terminated
                ? Result.Success
                : Errors.Events.SessionNotBound;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }
}
