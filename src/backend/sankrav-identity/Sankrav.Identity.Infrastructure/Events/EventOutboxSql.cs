using Npgsql;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed record RevisionTransitionWrite(
    Guid Actor,
    long? ExpectedRevision,
    string[] AllowedStatuses,
    string? NextStatus,
    bool RevokeSessions,
    bool DisconnectLinks,
    string RevokeReason,
    string EventType,
    short Priority,
    string? LogoutScope,
    string AuditMethod,
    string AuditOutcome);

internal sealed record MfaEnrollWriteParams(
    long MatchedStep,
    byte[][] RecoveryDigests,
    DateTimeOffset Now,
    string? CurrentSessionId = null,
    bool[]? NoticeSms = null,
    byte[][]? NoticePayloads = null);

public static class EventOutboxSql
{
    public const string OutboxReadyChannel = "identity_event_outbox_ready";
    public const string EventKeyChangedChannel = "identity_event_key_registry_changed";

    public static async Task<bool> RevokeForPasskeyRemovalAsync(
        NpgsqlConnection connection, Guid actor, long revision, DateTimeOffset now, TimeSpan retention, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var change = new RevisionTransitionWrite(actor, revision, ["active"], null, true, false,
            "passkey_removed", "SecurityRevisionChanged", 1, "subject", "passkey", "sessions_revoked");
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = Accounts.CredentialWriter.SignOutEverywhereSql;
        LifecycleCommand.BindTransition(cmd, change, now, retention);
        return await cmd.ExecuteScalarAsync(ct) is long;
    }

    internal static async Task<T> ExecuteWithDeadlockRetryAsync<T>(
        Func<Task<T>> operation,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return await operation();
            }
            catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.DeadlockDetected && attempt < 3)
            {
                await Task.Delay(15 + (attempt * 20), cancellationToken);
            }
        }
    }

    // Appended to CredentialWriter.Consequences after `changed` and `revoke_other_sessions`.
    // When @currentSid IS NOT NULL (portal password/MFA/method change), keeps @currentSid's client bindings
    // at the new revision, omits subject-wide logout on SecurityRevisionChanged, and emits session-scoped
    // SessionRevoked events ONLY for the revoked other sessions.
    internal const string ConsequencesOutboxFragment = """
        , keep_session_bindings AS (
          UPDATE public.identity_session_client_bindings b
          SET security_revision = ch.revision, last_issued_at_utc = @now
          FROM changed ch
          WHERE @rotate AND @currentSid IS NOT NULL
            AND b.session_id = @currentSid AND b.subject = ch.actor AND b.revoked_at_utc IS NULL
        ), session_tombstones AS (
          INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
          SELECT rs.session_id, rs.actor, @now, @retainUntil
          FROM revoke_other_sessions rs
          ON CONFLICT (session_id) DO NOTHING
        ), revoke_other_bindings AS (
          UPDATE public.identity_session_client_bindings b
          SET revoked_at_utc = COALESCE(b.revoked_at_utc, @now)
          FROM revoke_other_sessions rs
          WHERE b.subject = rs.actor AND b.session_id = rs.session_id AND b.revoked_at_utc IS NULL
          RETURNING b.session_id, b.product, b.client_id, b.logout_delivery_needed
        ), account_specs AS MATERIALIZED (
          SELECT
            ord::bigint AS sort_key,
            kind AS event_type,
            CASE kind
              WHEN 'SecurityRevisionChanged' THEN json_build_object('revision', ch.revision)::text
              WHEN 'ContactChanged' THEN json_build_object('contactVersion', GREATEST(ch.contact_version, 1))::text
              WHEN 'VerificationWithdrawn' THEN json_build_object('contactVersion', GREATEST(ch.contact_version, 1))::text
              WHEN 'ProfileChanged' THEN json_build_object('profileVersion', GREATEST(ch.profile_version, 1))::text
            END AS payload_json,
            CASE WHEN kind = 'SecurityRevisionChanged' THEN 1::smallint ELSE 10::smallint END AS priority,
            CASE WHEN kind = 'SecurityRevisionChanged' AND @currentSid IS NULL THEN 'subject' ELSE NULL END AS logout_scope,
            NULL::varchar(128) AS logout_sid
          FROM changed ch
          CROSS JOIN unnest(@events::text[]) WITH ORDINALITY AS e(kind, ord)
          WHERE kind IN ('SecurityRevisionChanged', 'ContactChanged', 'VerificationWithdrawn', 'ProfileChanged')
        ), affected_products AS MATERIALIZED (
          SELECT DISTINCT product
          FROM (
            SELECT l.product FROM public.identity_product_links l
            JOIN changed ch ON l.actor = ch.actor
            WHERE l.state = 'active'
            UNION
            SELECT b.product FROM public.identity_session_client_bindings b
            JOIN changed ch ON b.subject = ch.actor
            WHERE b.product <> '' AND b.revoked_at_utc IS NULL
            UNION
            SELECT rb.product FROM revoke_other_bindings rb
            WHERE rb.product <> ''
          ) src
          WHERE EXISTS (SELECT 1 FROM account_specs) OR EXISTS (SELECT 1 FROM revoke_other_bindings)
          ORDER BY product
        ), planned_rows AS MATERIALIZED (
          SELECT
            product,
            event_type,
            payload_json,
            priority,
            logout_scope,
            logout_sid,
            logout_client_ids,
            row_number() OVER (PARTITION BY product ORDER BY sort_group, sort_key, logout_sid NULLS FIRST) AS seq
          FROM (
            SELECT
              ap.product,
              1 AS sort_group,
              sp.sort_key,
              sp.event_type,
              sp.payload_json,
              sp.priority,
              sp.logout_scope,
              sp.logout_sid,
              CASE
                WHEN sp.logout_scope = 'subject' THEN COALESCE(
                  (SELECT array_agg(DISTINCT rb.client_id) FROM revoke_other_bindings rb
                   WHERE rb.product = ap.product AND rb.logout_delivery_needed),
                  ARRAY[]::text[])
                ELSE NULL
              END AS logout_client_ids
            FROM affected_products ap
            CROSS JOIN account_specs sp
            UNION ALL
            SELECT
              rb.product,
              2 AS sort_group,
              0::bigint AS sort_key,
              'SessionRevoked' AS event_type,
              json_build_object('sid', rb.session_id)::text AS payload_json,
              1::smallint AS priority,
              'session' AS logout_scope,
              rb.session_id AS logout_sid,
              COALESCE(array_agg(DISTINCT rb.client_id) FILTER (WHERE rb.logout_delivery_needed), ARRAY[]::text[]) AS logout_client_ids
            FROM revoke_other_bindings rb
            WHERE @currentSid IS NOT NULL AND rb.product <> ''
            GROUP BY rb.product, rb.session_id
          ) all_planned
        ), product_counts AS MATERIALIZED (
          SELECT product, count(*)::bigint AS cnt
          FROM planned_rows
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
            gen_random_uuid(), pr.product, cb.base_position + pr.seq, ch.actor, pr.event_type, @now, 1,
            pr.payload_json, pr.priority, NULL, pr.logout_scope, pr.logout_sid, pr.logout_client_ids,
            'pending', 0, @now
          FROM changed ch
          CROSS JOIN planned_rows pr
          JOIN counter_bases cb ON cb.product = pr.product
          RETURNING id
        )
        """;

    // Appended to the final SELECT of queries that emit into `outbox_rows` so PostgreSQL
    // actually evaluates pg_notify (unreferenced SELECT CTEs are skipped by the planner).
    internal const string NotifyOutboxFromClause = "\n" + """
        FROM (SELECT 1) _anchor
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1')
          WHERE EXISTS (SELECT 1 FROM outbox_rows)
        ) _notify ON true
        """;

    internal const string NotifyOutboxLateralJoin = "\n" + """
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1')
          WHERE EXISTS (SELECT 1 FROM outbox_rows)
        ) _notify ON true
        """;

    // Used by CredentialWriter's single revision transition CTE after `changed(actor, status, revision)`.
    internal const string RevisionTransitionConsequencesFragment = """
        , revoked_sessions AS (
          UPDATE public.identity_provider_sessions ps
          SET revoked_at_utc = @now, revocation_reason = @revoke_reason
          FROM changed ch
          WHERE @revoke_sessions AND ps.actor = ch.actor AND ps.revoked_at_utc IS NULL
          RETURNING ps.session_id, ps.actor
        ), tombstones AS (
          INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
          SELECT rs.session_id, rs.actor, @now, @retainUntil
          FROM revoked_sessions rs
          ON CONFLICT (session_id) DO NOTHING
        ), revoked_bindings AS (
          UPDATE public.identity_session_client_bindings b
          SET revoked_at_utc = COALESCE(b.revoked_at_utc, @now)
          FROM changed ch
          WHERE @revoke_sessions AND b.subject = ch.actor AND b.revoked_at_utc IS NULL
          RETURNING b.client_id, b.product, b.logout_delivery_needed
        ), disconnected_links AS (
          UPDATE public.identity_product_links l
          SET state = 'disconnected', disconnected_at_utc = @now, updated_at_utc = @now
          FROM changed ch
          WHERE @disconnect_links AND l.actor = ch.actor AND l.state = 'active'
          RETURNING l.product
        ), affected_products AS MATERIALIZED (
          SELECT DISTINCT product
          FROM (
            SELECT l.product FROM public.identity_product_links l
            JOIN changed ch ON l.actor = ch.actor
            WHERE l.state = 'active' OR (@event_type='AccountClosed' AND l.protected_history)
            UNION
            SELECT dl.product FROM disconnected_links dl
            UNION
            SELECT rb.product FROM revoked_bindings rb WHERE rb.product <> ''
          ) src
          WHERE NOT (@event_type = 'AccountEnabled' AND EXISTS (SELECT 1 FROM changed WHERE status <> 'active'))
          ORDER BY product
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
             status, attempts, next_attempt_at_utc)
          SELECT
            gen_random_uuid(), bc.product, bc.last_position, ch.actor, @event_type, @now, 1,
            json_build_object('revision', ch.revision)::text, @priority, NULL, @logout_scope, NULL,
            CASE
              WHEN @logout_scope IS NOT NULL THEN COALESCE(
                (SELECT array_agg(DISTINCT rb.client_id) FROM revoked_bindings rb
                 WHERE rb.product = bc.product AND rb.logout_delivery_needed),
                ARRAY[]::text[])
              ELSE NULL
            END,
            'pending', 0, @now
          FROM changed ch
          CROSS JOIN bumped_counters bc
          RETURNING id
        ), events AS (
          INSERT INTO public.account_event (actor, event_type, revision, recorded)
          SELECT actor, @event_type, revision, @now FROM changed
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT actor, @audit_method, @audit_outcome, @now FROM changed
        )
        SELECT ch.revision,
          (SELECT count(*)::int FROM revoked_sessions),
          COALESCE((SELECT array_agg(DISTINCT client_id) FROM revoked_bindings), ARRAY[]::text[]),
          ch.status
        FROM changed ch
        """ + NotifyOutboxLateralJoin;
}
