using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Accounts;

namespace Sankrav.Identity.Infrastructure.Accounts;

// All credential changes take the subject row before proofs and contacts. Each CTE chain commits as one statement.
internal sealed class CredentialWriter(
    NpgsqlDataSource database,
    AccountLimits limits,
    AccountSecrets secrets,
    IOptions<AccountOptions> options)
{
    private const string Consume = """
        WITH target AS MATERIALIZED (
          SELECT actor,pending_hash FROM account_challenge WHERE id=@id AND purpose=@purpose
        ),
        """ + AccountLimits.Counters + """
        , subject AS MATERIALIZED (
          SELECT u."Id" AS actor,u.security_revision,u."Status",u."ProtectedRecovery" FROM "AspNetUsers" u
          JOIN target t ON u."Id"=t.actor CROSS JOIN gate
          WHERE allowed AND NOT u."TwoFactorEnabled" AND u."Status" IN ('pending','active')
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
            c.kind,s."Status",s."ProtectedRecovery",
            ((@purpose<>'Reset' AND code_until>@now AND digest=@digest) OR coalesce(link_digest=@digest,false)) AS valid
        ), accepted AS (
          SELECT * FROM attempted WHERE valid AND NOT ("ProtectedRecovery" AND "Status"='pending')
        ), purge AS (
          DELETE FROM account_delivery WHERE challenge=@id AND EXISTS(SELECT FROM attempted WHERE consumed IS NOT NULL)
        ),
        """;

    private const string Confirm = """
        retired AS (
          UPDATE account_contact c SET state='retired',revision=c.revision+1 FROM accepted a
          WHERE @purpose='Change' AND c.actor=a.actor AND c.kind=a.kind AND c.state='verified' AND c.purpose='login'
          RETURNING c.id
        ), verified AS (
          UPDATE account_contact c SET state='verified',verified_at=coalesce(verified_at,@now),
            revision=c.revision+CASE WHEN c.state='pending' THEN 1 ELSE 0 END
          FROM accepted a CROSS JOIN (SELECT count(*) FROM retired) prior
          WHERE c.id=a.contact AND @purpose<>'Reset' RETURNING c.id
        ), changed AS (
          UPDATE "AspNetUsers" u SET "Status"='active',"UpdatedAtUtc"=@now,
            "PasswordHash"=coalesce(a.pending_hash,u."PasswordHash"),
            "PasswordEnrolledAtUtc"=CASE WHEN a.pending_hash IS NOT NULL THEN @now ELSE u."PasswordEnrolledAtUtc" END,
            "ProfileVersion"="ProfileVersion"+CASE WHEN @purpose='Change' THEN 1 ELSE 0 END,
            "SecurityStamp"=CASE WHEN @rotate THEN @stamp ELSE "SecurityStamp" END,
            security_revision=security_revision+CASE WHEN @rotate THEN 1 ELSE 0 END
          FROM accepted a JOIN verified v ON v.id=a.contact WHERE u."Id"=a.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision
        ),
        """;

    private const string Password = """
        WITH changed AS (
          UPDATE "AspNetUsers" SET "PasswordHash"=@hash,"PasswordEnrolledAtUtc"=@now,
            "PasswordRevokedAtUtc"=CASE WHEN "PasswordHash" IS NOT NULL THEN @now ELSE "PasswordRevokedAtUtc" END,
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now,
            "LockoutLevel"=0,"LockoutEnd"=NULL,"AccessFailedCount"=0
          WHERE "Id"=@owner AND security_revision=@rev AND "Status"='active' AND NOT "TwoFactorEnabled"
          RETURNING "Id" AS actor,security_revision AS revision
        ),
        """;

    private const string Consequences = """
        invalidated AS (
          UPDATE account_challenge h SET consumed=@now,pending_hash=NULL FROM changed ch
          WHERE h.actor=ch.actor AND h.id<>@id AND h.consumed IS NULL AND @rotate
        ), removed AS (
          DELETE FROM account_delivery d USING changed ch
          WHERE d.actor=ch.actor AND d.challenge IS NOT NULL AND d.challenge<>@id AND @rotate
        ), notices AS (
          INSERT INTO account_delivery(id,actor,sms,payload,due,expires)
          SELECT gen_random_uuid(),c.actor,c.kind='phone',c.notice,@now,@noticeUntil
          FROM account_contact c JOIN changed USING(actor)
          WHERE c.state='verified' AND c.purpose='login' AND @rotate
        ), events AS (
          INSERT INTO account_event(actor,event_type,revision,recorded)
          SELECT actor,kind,revision,@now FROM changed CROSS JOIN unnest(@events) AS kind
        )
        """;

    private const string VerificationResult = """
        , enrolled AS (
          INSERT INTO account_event(actor,event_type,revision,recorded)
          SELECT a.actor,'ContactVerified',a.revision,@now FROM accepted a WHERE @purpose='Phone' AND a."Status"='pending'
        ), audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded)
          SELECT (SELECT actor FROM attempted),@purpose,CASE WHEN EXISTS(SELECT FROM accepted) THEN 'confirmed' ELSE 'rejected' END,@now
        )
        SELECT coalesce(ch.actor,a.actor),coalesce(ch.revision,a.revision),
          EXISTS(SELECT FROM attempted WHERE valid AND "ProtectedRecovery" AND "Status"='pending'),gate.allowed
        FROM gate LEFT JOIN accepted a ON true LEFT JOIN changed ch ON true
        """;

    internal async Task<(Authentication? Result, bool Review, bool Limited)> ConsumeAsync(
        Proof proof,
        RequestOrigin origin,
        DateTimeOffset now,
        CancellationToken token)
    {
        await using var cmd = database.CreateCommand(Consume + Confirm + Consequences + VerificationResult);
        var p = cmd.Parameters;
        limits.Bind(cmd, proof.Id.ToString("N"), origin, now, null);
        var purpose = proof.Purpose;
        var rotate = purpose is ProofPurpose.Change or ProofPurpose.Enrollment;
        p.AddWithValue("purpose", purpose.ToString());
        p.AddWithValue("digest", secrets.Digest($"{purpose}:{proof.Id:N}", proof.Value));
        p.AddWithValue("max", options.Value.Attempts);
        p.AddWithValue("smsOn", options.Value.SmsEnabled);
        p.AddWithValue("owner", proof.Recent?.Actor ?? Guid.Empty);
        p.AddWithValue("rev", proof.Recent?.Revision ?? 0);
        string[] events = purpose switch
        {
            ProofPurpose.Enrollment => ["ContactVerified", "ProfileChanged", "SecurityRevisionChanged"],
            ProofPurpose.Change => ["ContactVerified", "ContactChanged", "ProfileChanged", "SecurityRevisionChanged"],
            _ => [],
        };
        BindChanges(p, proof.Id, now, rotate, events);
        await using var reader = await cmd.ExecuteReaderAsync(token);
        await reader.ReadAsync(token);
        var result = reader.IsDBNull(0) ? null : new Authentication(reader.GetGuid(0), reader.GetInt64(1), purpose.ToString(), now);
        return (result, reader.GetBoolean(2), !reader.GetBoolean(3));
    }

    internal async Task<bool> WritePasswordAsync(Authentication auth, string hash, DateTimeOffset now, CancellationToken token)
    {
        const string sql = Password + Consequences + """
            , audit AS (
              INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'password','changed',@now FROM changed
            )
            SELECT EXISTS(SELECT FROM changed)
            """;
        await using var cmd = database.CreateCommand(sql);
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("hash", hash);
        p.AddWithValue("owner", auth.Actor);
        p.AddWithValue("rev", auth.Revision);
        BindChanges(p, Guid.Empty, now, true, ["SecurityRevisionChanged"]);
        return await cmd.ExecuteScalarAsync(token) is true;
    }

    private static void BindChanges(NpgsqlParameterCollection p, Guid id, DateTimeOffset now, bool rotate, string[] events)
    {
        p.AddWithValue("id", id);
        p.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        p.AddWithValue("rotate", rotate);
        p.AddWithValue("noticeUntil", now.AddHours(1));
        p.AddWithValue("events", NpgsqlDbType.Array | NpgsqlDbType.Text, events);
    }
}
