using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Accounts;

internal static class CredentialWriterFragments
{
    internal const string Consume = """
        WITH target AS MATERIALIZED (
          SELECT actor,pending_hash FROM account_challenge WHERE id=@id AND purpose=@purpose
        ),
        """ + AccountLimits.Counters + """
        , subject AS MATERIALIZED (
          SELECT u."Id" AS actor,u.security_revision,u."Status",u."ProtectedRecovery",u."TwoFactorEnabled"
          FROM "AspNetUsers" u
          JOIN target t ON u."Id"=t.actor CROSS JOIN gate
          WHERE allowed AND u."Status" IN ('pending','active')
            AND (@purpose<>'Change' OR (u."Id"=@owner AND u.security_revision=@rev))
          FOR UPDATE OF u
        ), attempted AS (
          UPDATE account_challenge h SET attempts=attempts+1,
            pending_hash=CASE WHEN attempts+1<@max AND NOT(
              (code_until>@now AND digest=@digest) OR coalesce(link_digest=@digest,false)) THEN h.pending_hash END,
            consumed=CASE WHEN attempts+1>=@max OR
            ((@purpose<>'Reset' AND code_until>@now AND digest=@digest) OR link_digest=@digest) THEN @now END
          FROM subject s,account_contact c
          WHERE h.id=@id AND h.actor=s.actor AND h.revision=s.security_revision AND h.contact=c.id AND c.actor=s.actor
            AND h.consumed IS NULL AND h.expires>@now AND h.attempts<@max AND c.purpose='login'
            AND ((s."Status"='pending' AND c.state='pending' AND @purpose IN ('Phone','Enrollment'))
              OR (s."Status"='active' AND ((c.state='verified' AND @purpose IN ('Phone','Reset'))
                OR (c.state='pending' AND @purpose='Change'))))
            AND (c.kind<>'phone' OR (@smsOn AND EXISTS(
              SELECT FROM identity_feature_switches WHERE name='sms_delivery' AND enabled)))
            AND NOT EXISTS(SELECT FROM account_quarantine q WHERE q.kind=c.kind AND q.normalized=c.normalized)
          RETURNING h.actor,h.contact,(SELECT pending_hash FROM target) AS pending_hash,h.revision,h.consumed,
            c.kind,s."Status",s."ProtectedRecovery",s."TwoFactorEnabled",
            ((@purpose<>'Reset' AND code_until>@now AND digest=@digest) OR coalesce(link_digest=@digest,false)) AS valid
        ), accepted AS (
          SELECT * FROM attempted WHERE valid AND NOT ("ProtectedRecovery" AND "Status"='pending')
        ), purge AS (
          DELETE FROM account_delivery WHERE challenge=@id AND EXISTS(SELECT FROM attempted WHERE consumed IS NOT NULL)
        ),
        """;

    // Only MFA confirmation can refresh authentication time. The admin role shares the
    // withdrawal statement and deliberately has no UPDATE privilege on auth_time_utc.
    internal const string Consequences = BeforeAuthentication + SessionEffects;
    internal const string MfaConsequences = BeforeAuthentication + " auth_time_utc=@now, " + SessionEffects;

    private const string BeforeAuthentication = """
        invalidated AS (
          UPDATE account_challenge h SET consumed=@now,pending_hash=NULL FROM changed ch
          WHERE h.actor=ch.actor AND h.id<>@id AND h.consumed IS NULL AND @rotate
        ), removed AS (
          DELETE FROM account_delivery d USING changed ch
          WHERE d.actor=ch.actor AND d.challenge IS NOT NULL AND d.challenge<>@id AND @rotate
        ), notices AS (
          INSERT INTO account_delivery(id,actor,sms,payload,due,expires)
          SELECT gen_random_uuid(),ch.actor,n.sms,n.payload,@now,@noticeUntil
          FROM changed ch CROSS JOIN unnest(@noticeSms::bool[],@noticePayloads::bytea[]) AS n(sms,payload)
          WHERE @rotate AND cardinality(@noticePayloads)>0
          UNION ALL
          SELECT gen_random_uuid(),c.actor,c.kind='phone',c.notice,@now,@noticeUntil
          FROM account_contact c JOIN changed USING(actor)
          WHERE c.state='verified' AND c.purpose='login' AND @rotate AND cardinality(@noticePayloads)=0
            AND (@excludeNoticeContactId IS NULL OR c.id<>@excludeNoticeContactId)
        ), keep_session AS (
          UPDATE identity_provider_sessions ps
          SET security_revision=ch.revision, last_seen_at_utc=@now,
        """;

    private const string SessionEffects = """
            amr=CASE WHEN cardinality(@addAmr)>0
              THEN ARRAY(SELECT DISTINCT m FROM unnest(ps.amr || @addAmr) AS m)
              ELSE ps.amr END
          FROM changed ch
          WHERE @rotate AND @currentSid IS NOT NULL AND ps.session_id=@currentSid AND ps.actor=ch.actor AND ps.revoked_at_utc IS NULL
        ), revoke_other_sessions AS (
          UPDATE identity_provider_sessions ps
          SET revoked_at_utc=@now, revocation_reason='revision_changed'
          FROM changed ch
          WHERE @rotate AND ps.actor=ch.actor AND ps.revoked_at_utc IS NULL
            AND (@currentSid IS NULL OR ps.session_id<>@currentSid)
          RETURNING ps.session_id, ps.actor
        ), events AS (
          INSERT INTO account_event(actor,event_type,revision,recorded)
          SELECT actor,kind,revision,@now FROM changed CROSS JOIN unnest(@events) AS kind
        )
        """ + EventOutboxSql.ConsequencesOutboxFragment;

    internal const string VerificationResult = """
        , enrolled AS (
          INSERT INTO account_event(actor,event_type,revision,recorded)
          SELECT a.actor,'ContactVerified',a.revision,@now FROM accepted a WHERE @purpose='Phone' AND a."Status"='pending'
        ), audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded)
          SELECT (SELECT actor FROM attempted),@purpose,CASE WHEN EXISTS(SELECT FROM accepted) THEN 'confirmed' ELSE 'rejected' END,@now
        )
        SELECT coalesce(ch.actor,a.actor),coalesce(ch.revision,a.revision),
          EXISTS(SELECT FROM attempted WHERE valid AND "ProtectedRecovery" AND "Status"='pending'),gate.allowed,
          coalesce(a."TwoFactorEnabled",false)
        FROM gate LEFT JOIN accepted a ON true LEFT JOIN changed ch ON true
        """ + EventOutboxSql.NotifyOutboxLateralJoin;
}
