using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Infrastructure.Portal;

internal static class MfaSql
{
    internal const string ReadNoticeTargets = """
        SELECT u."Language",
          COALESCE((
            SELECT array_agg(c.kind || '|' || CASE WHEN c.kind='phone' THEN c.normalized ELSE c.original END)
            FROM public.account_contact c
            WHERE c.actor = u."Id" AND c.state = 'verified' AND c.purpose = 'login'
          ), ARRAY[]::text[])
        FROM public."AspNetUsers" u
        WHERE u."Id" = @actor AND u."Status" = 'active'
        LIMIT 1
        """;

    internal const string ReadFactorWithLimits = """
        WITH target AS MATERIALIZED (
          SELECT @actor::uuid AS actor
        ),
        """ + AccountLimits.Counters + """
        , factor AS (
          SELECT f.id, f.protected_secret, f.last_used_step, u.security_revision, u."Status", u."TwoFactorEnabled",
            (u.mfa_lockout_end_utc IS NOT NULL AND u.mfa_lockout_end_utc > @now) AS locked_out, u.mfa_lockout_end_utc
          FROM public."AspNetUsers" u
          LEFT JOIN public.account_factor f ON f.actor = u."Id" AND f.method = 'totp' AND f.state = 'active'
          WHERE u."Id" = @actor
          LIMIT 1
        )
        SELECT gate.allowed, f.id, f.protected_secret, f.last_used_step, f.security_revision,
          f."Status", f."TwoFactorEnabled", COALESCE(f.locked_out, false), f.mfa_lockout_end_utc
        FROM gate LEFT JOIN factor f ON true
        """;

    internal const string RecordTotpOutcome = """
        WITH updated AS (
          UPDATE public.account_factor f
          SET last_used_step = @step
          FROM public."AspNetUsers" u
          WHERE @valid AND f.id = @factorId AND f.state = 'active'
            AND (f.last_used_step IS NULL OR f.last_used_step < @step)
            AND u."Id" = @actor AND u.security_revision = @rev AND u."Status" = 'active'
            AND (u.mfa_lockout_end_utc IS NULL OR u.mfa_lockout_end_utc <= @now)
          RETURNING f.id
        ), lockout AS (
          UPDATE public."AspNetUsers" u SET
            mfa_failed_count = CASE WHEN EXISTS(SELECT 1 FROM updated) OR u.mfa_failed_count + 1 >= @threshold
              THEN 0 ELSE u.mfa_failed_count + 1 END,
            mfa_lockout_end_utc = CASE
              WHEN EXISTS(SELECT 1 FROM updated) THEN NULL
              WHEN u.mfa_failed_count + 1 >= @threshold THEN @now + @lockoutDuration * (1 << least(u.mfa_lockout_level, 6))
              ELSE NULL END,
            mfa_lockout_level = CASE
              WHEN EXISTS(SELECT 1 FROM updated) THEN 0
              ELSE u.mfa_lockout_level + CASE WHEN u.mfa_failed_count + 1 >= @threshold THEN 1 ELSE 0 END END
          WHERE u."Id" = @actor AND u."Status" = 'active' AND (u.mfa_lockout_end_utc IS NULL OR u.mfa_lockout_end_utc <= @now)
          RETURNING mfa_lockout_end_utc
        ), sess AS (
          INSERT INTO public.identity_provider_sessions
            (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc,
             last_seen_at_utc, idle_expires_at_utc, absolute_expires_at_utc, security_revision)
          SELECT @sid, @actor, @now, @amr, @mode, @device, @now, @now, @idle_exp, @abs_exp, @rev
          FROM updated
          WHERE @sid IS NOT NULL
          ON CONFLICT (session_id) DO UPDATE
          SET auth_time_utc = EXCLUDED.auth_time_utc,
              amr = EXCLUDED.amr,
              security_revision = EXCLUDED.security_revision,
              last_seen_at_utc = EXCLUDED.last_seen_at_utc
          WHERE public.identity_provider_sessions.actor = EXCLUDED.actor
            AND public.identity_provider_sessions.revoked_at_utc IS NULL
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          VALUES (@actor, 'totp',
            CASE WHEN EXISTS(SELECT 1 FROM updated) THEN 'accepted'
                 WHEN EXISTS(SELECT 1 FROM lockout WHERE mfa_lockout_end_utc IS NOT NULL) THEN 'lockout'
                 ELSE 'rejected' END, @now)
        )
        SELECT EXISTS(SELECT 1 FROM updated), (SELECT mfa_lockout_end_utc FROM lockout WHERE mfa_lockout_end_utc IS NOT NULL LIMIT 1)
        """;

    internal const string ConsumeRecoveryCode = """
        WITH target AS MATERIALIZED (
          SELECT @actor::uuid AS actor
        ),
        """ + AccountLimits.Counters + """
        , usr AS (
          SELECT u."Id" AS actor, u.security_revision, u."Status", u."TwoFactorEnabled", u."Language",
            (u.mfa_lockout_end_utc IS NOT NULL AND u.mfa_lockout_end_utc > @now) AS locked_out, u.mfa_lockout_end_utc
          FROM public."AspNetUsers" u
          WHERE u."Id" = @actor
          FOR UPDATE OF u
        ), subject AS MATERIALIZED (
          SELECT u.actor, u.security_revision
          FROM usr u CROSS JOIN gate
          WHERE gate.allowed AND NOT u.locked_out AND u."Status" = 'active' AND u."TwoFactorEnabled"
            AND (@expectedRev IS NULL OR u.security_revision = @expectedRev)
        ), consumed AS (
          UPDATE public.account_recovery_code r
          SET consumed_at_utc = @now
          FROM subject s
          WHERE r.actor = s.actor AND r.code_digest = @digest AND r.consumed_at_utc IS NULL
          RETURNING r.id, s.security_revision
        ), remaining AS (
          SELECT count(*)::int AS cnt
          FROM public.account_recovery_code r
          WHERE r.actor = @actor AND r.consumed_at_utc IS NULL
            AND NOT EXISTS (SELECT 1 FROM consumed c WHERE c.id = r.id)
        )
        SELECT gate.allowed,
          EXISTS(SELECT 1 FROM consumed) AS ok,
          (SELECT security_revision FROM consumed LIMIT 1),
          (SELECT cnt FROM remaining),
          COALESCE((SELECT locked_out FROM usr LIMIT 1), false),
          COALESCE((SELECT security_revision FROM usr LIMIT 1), 0),
          (SELECT "Language" FROM usr LIMIT 1),
          COALESCE((
            SELECT array_agg(c.kind || '|' || CASE WHEN c.kind='phone' THEN c.normalized ELSE c.original END)
            FROM public.account_contact c
            WHERE c.actor = @actor AND c.state = 'verified' AND c.purpose = 'login'
          ), ARRAY[]::text[]),
          (SELECT mfa_lockout_end_utc FROM usr LIMIT 1)
        FROM gate
        """;

    internal const string RecordRecoveryOutcome = """
        WITH lockout AS (
          UPDATE public."AspNetUsers" u SET
            mfa_failed_count = CASE WHEN @notify OR u.mfa_failed_count + 1 >= @threshold
              THEN 0 ELSE u.mfa_failed_count + 1 END,
            mfa_lockout_end_utc = CASE
              WHEN @notify THEN NULL
              WHEN u.mfa_failed_count + 1 >= @threshold THEN @now + @lockoutDuration * (1 << least(u.mfa_lockout_level, 6))
              ELSE NULL END,
            mfa_lockout_level = CASE
              WHEN @notify THEN 0
              ELSE u.mfa_lockout_level + CASE WHEN u.mfa_failed_count + 1 >= @threshold THEN 1 ELSE 0 END END
          WHERE u."Id" = @actor AND u."Status" = 'active' AND (u.mfa_lockout_end_utc IS NULL OR u.mfa_lockout_end_utc <= @now)
          RETURNING mfa_lockout_end_utc
        ), sess AS (
          INSERT INTO public.identity_provider_sessions
            (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc,
             last_seen_at_utc, idle_expires_at_utc, absolute_expires_at_utc, security_revision)
          SELECT @sid, @actor, @now, @amr, @mode, @device, @now, @now, @idle_exp, @abs_exp, @rev
          WHERE @notify AND @sid IS NOT NULL
          ON CONFLICT (session_id) DO UPDATE
          SET auth_time_utc = EXCLUDED.auth_time_utc,
              amr = EXCLUDED.amr,
              security_revision = EXCLUDED.security_revision,
              last_seen_at_utc = EXCLUDED.last_seen_at_utc
          WHERE public.identity_provider_sessions.actor = EXCLUDED.actor
            AND public.identity_provider_sessions.revoked_at_utc IS NULL
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          VALUES (@actor, 'recovery_code',
            CASE WHEN @notify THEN 'accepted'
                 WHEN EXISTS(SELECT 1 FROM lockout WHERE mfa_lockout_end_utc IS NOT NULL) THEN 'lockout'
                 ELSE 'rejected' END, @now)
        ), notices AS (
          INSERT INTO public.account_delivery (id, actor, sms, payload, due, expires)
          SELECT gen_random_uuid(), @actor, n.sms, n.payload, @now, @noticeUntil
          FROM unnest(@noticeSms::bool[], @noticePayloads::bytea[]) AS n(sms, payload)
          WHERE @notify AND cardinality(@noticePayloads) > 0
        )
        SELECT (SELECT mfa_lockout_end_utc FROM lockout WHERE mfa_lockout_end_utc IS NOT NULL LIMIT 1)
        """;
}
