using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Infrastructure.Accounts;

// Single revision and security stamp writer. All credential, factor, last-method and sign-out-everywhere
// mutations lock the subject row first and commit as one atomic statement.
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
          WHERE "Id"=@owner AND security_revision=@rev AND "Status"='active'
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
          SELECT gen_random_uuid(),ch.actor,n.sms,n.payload,@now,@noticeUntil
          FROM changed ch CROSS JOIN unnest(@noticeSms::bool[],@noticePayloads::bytea[]) AS n(sms,payload)
          WHERE @rotate AND cardinality(@noticePayloads)>0
          UNION ALL
          SELECT gen_random_uuid(),c.actor,c.kind='phone',c.notice,@now,@noticeUntil
          FROM account_contact c JOIN changed USING(actor)
          WHERE c.state='verified' AND c.purpose='login' AND @rotate AND cardinality(@noticePayloads)=0
        ), keep_session AS (
          UPDATE identity_provider_sessions ps
          SET security_revision=ch.revision, last_seen_at_utc=@now,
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
          EXISTS(SELECT FROM attempted WHERE valid AND "ProtectedRecovery" AND "Status"='pending'),gate.allowed,
          coalesce(a."TwoFactorEnabled",false)
        FROM gate LEFT JOIN accepted a ON true LEFT JOIN changed ch ON true
        """;

    internal const string ConfirmMfaSql = """
        WITH subject AS (
          SELECT u."Id" AS actor FROM "AspNetUsers" u
          WHERE u."Id"=@owner AND u.security_revision=@rev AND u."Status"='active'
            AND EXISTS(SELECT 1 FROM identity_feature_switches WHERE name='mfa_enrollment_available' AND enabled)
            AND NOT EXISTS(SELECT 1 FROM account_factor f WHERE f.actor=u."Id" AND f.method='totp' AND f.state='active')
          FOR UPDATE OF u
        ), factor AS (
          INSERT INTO account_factor(id,actor,method,label,protected_secret,state,enrolled_at_utc,last_used_step)
          SELECT @factorId,actor,'totp',@label,@secret,'active',@now,@step FROM subject
          RETURNING actor
        ), retired_codes AS (
          UPDATE account_recovery_code r SET consumed_at_utc=@now
          FROM factor f WHERE r.actor=f.actor AND r.consumed_at_utc IS NULL
        ), codes AS (
          INSERT INTO account_recovery_code(id,actor,batch_id,code_digest,created_at_utc)
          SELECT gen_random_uuid(),f.actor,@batchId,d,@now
          FROM factor f CROSS JOIN unnest(@digests::bytea[]) AS d
        ), changed AS (
          UPDATE "AspNetUsers" u SET "TwoFactorEnabled"=true,
            mfa_failed_count=0,mfa_lockout_end_utc=NULL,mfa_lockout_level=0,
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now
          FROM factor f WHERE u."Id"=f.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'totp','enrolled',@now FROM changed
        )
        SELECT (SELECT revision FROM changed),
          EXISTS(SELECT 1 FROM identity_feature_switches WHERE name='mfa_enrollment_available' AND enabled),
          EXISTS(SELECT 1 FROM account_factor WHERE actor=@owner AND method='totp' AND state='active')
        """;

    internal const string RegenerateRecoveryCodesSql = """
        WITH subject AS (
          SELECT u."Id" AS actor FROM "AspNetUsers" u
          WHERE u."Id"=@owner AND u.security_revision=@rev AND u."Status"='active' AND u."TwoFactorEnabled"
          FOR UPDATE OF u
        ), retired_codes AS (
          UPDATE account_recovery_code r SET consumed_at_utc=@now
          FROM subject s WHERE r.actor=s.actor AND r.consumed_at_utc IS NULL
        ), codes AS (
          INSERT INTO account_recovery_code(id,actor,batch_id,code_digest,created_at_utc)
          SELECT gen_random_uuid(),s.actor,@batchId,d,@now
          FROM subject s CROSS JOIN unnest(@digests::bytea[]) AS d
        ), changed AS (
          UPDATE "AspNetUsers" u SET
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now
          FROM subject s WHERE u."Id"=s.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'recovery_codes','regenerated',@now FROM changed
        )
        SELECT revision FROM changed
        """;

    internal const string RemoveAuthenticatorSql = """
        WITH subject AS (
          SELECT u."Id" AS actor FROM "AspNetUsers" u
          WHERE u."Id"=@owner AND u.security_revision=@rev AND u."Status"='active' AND u."TwoFactorEnabled"
          FOR UPDATE OF u
        ), revoked AS (
          UPDATE account_factor f SET state='revoked',revoked_at_utc=@now
          FROM subject s WHERE f.actor=s.actor AND f.method='totp' AND f.state='active'
          RETURNING f.actor
        ), retired_codes AS (
          UPDATE account_recovery_code r SET consumed_at_utc=@now
          FROM revoked rv WHERE r.actor=rv.actor AND r.consumed_at_utc IS NULL
        ), changed AS (
          UPDATE "AspNetUsers" u SET "TwoFactorEnabled"=false,
            mfa_failed_count=0,mfa_lockout_end_utc=NULL,mfa_lockout_level=0,
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now
          FROM revoked rv WHERE u."Id"=rv.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'totp','removed',@now FROM changed
        )
        SELECT revision FROM changed
        """;

    // Last-method guard (Sequence diagram 4): check and removal execute in one locked statement.
    internal const string RemoveSignInMethodSql = """
        WITH subject AS (
          SELECT u."Id" AS actor,u."PasswordHash" IS NOT NULL AS has_pw,
            (SELECT count(*) FROM account_contact c
             WHERE c.actor=u."Id" AND c.state='verified' AND c.purpose='login' AND c.kind='phone') AS phones,
            (SELECT count(*) FROM account_contact c
             WHERE c.actor=u."Id" AND c.state='verified' AND c.purpose='login' AND c.kind='email') AS emails
          FROM "AspNetUsers" u
          WHERE u."Id"=@owner AND u.security_revision=@rev AND u."Status"='active'
          FOR UPDATE OF u
        ), target_contact AS (
          SELECT c.id,c.kind FROM account_contact c JOIN subject s ON c.actor=s.actor
          WHERE @method<>'password' AND c.id=@contactId AND c.state='verified' AND c.purpose='login'
        ), allowed AS (
          SELECT s.actor FROM subject s
          WHERE (@method='password' AND s.has_pw AND s.phones >= 1)
             OR (@method<>'password' AND EXISTS(
               SELECT 1 FROM target_contact tc
               WHERE (tc.kind='email' AND ((s.emails - 1 >= 1 AND s.has_pw) OR s.phones >= 1))
                  OR (tc.kind='phone' AND ((s.phones - 1 >= 1) OR (s.has_pw AND s.emails >= 1)))
             ))
        ), retired_contact AS (
          UPDATE account_contact c SET state='retired',revision=c.revision+1
          FROM allowed a JOIN target_contact tc ON true
          WHERE c.id=tc.id AND c.actor=a.actor
          RETURNING c.id
        ), changed AS (
          UPDATE "AspNetUsers" u SET
            "PasswordHash"=CASE WHEN @method='password' THEN NULL ELSE u."PasswordHash" END,
            "PasswordRevokedAtUtc"=CASE WHEN @method='password' THEN @now ELSE u."PasswordRevokedAtUtc" END,
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now
          FROM allowed a WHERE u."Id"=a.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,@method,'removed',@now FROM changed
        )
        SELECT revision FROM changed
        """;

    internal const string SignOutEverywhereSql = """
        WITH subject AS (
          SELECT u."Id" AS actor FROM "AspNetUsers" u
          WHERE u."Id"=@owner AND u.security_revision=@rev AND u."Status"='active'
          FOR UPDATE OF u
        ), changed AS (
          UPDATE "AspNetUsers" u SET
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now
          FROM subject s WHERE u."Id"=s.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision
        ), revoked_sessions AS (
          UPDATE identity_provider_sessions ps SET revoked_at_utc=@now,revocation_reason='sign_out_everywhere'
          FROM changed ch WHERE ps.actor=ch.actor AND ps.revoked_at_utc IS NULL
          RETURNING ps.session_id
        ), revoked_bindings AS (
          UPDATE identity_session_client_bindings b SET revoked_at_utc=COALESCE(b.revoked_at_utc,@now)
          FROM changed ch WHERE b.subject=ch.actor AND b.revoked_at_utc IS NULL
          RETURNING b.client_id
        ), events AS (
          INSERT INTO account_event(actor,event_type,revision,recorded)
          SELECT actor,'SecurityRevisionChanged',revision,@now FROM changed
        ), audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded)
          SELECT actor,'session','sign_out_everywhere',@now FROM changed
        )
        SELECT ch.revision,
          (SELECT count(*)::int FROM revoked_sessions),
          COALESCE((SELECT array_agg(DISTINCT client_id) FROM revoked_bindings), ARRAY[]::text[])
        FROM changed ch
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
        BindChanges(p, new(proof.Id, now, rotate, events, proof.Recent?.SessionId));
        await using var reader = await cmd.ExecuteReaderAsync(token);
        await reader.ReadAsync(token);
        var needsMfa = purpose == ProofPurpose.Phone && reader.GetBoolean(4);
        var result = reader.IsDBNull(0)
            ? null
            : new Authentication(reader.GetGuid(0), reader.GetInt64(1), purpose.ToString(), now, needsMfa);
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
        BindChanges(p, new(Guid.Empty, now, true, ["SecurityRevisionChanged"], auth.SessionId));
        return await cmd.ExecuteScalarAsync(token) is true;
    }

    internal async Task<(long? Revision, bool EnrollmentEnabled, bool AlreadyEnrolled)> ConfirmMfaEnrollmentAsync(
        Guid actor,
        long expectedRevision,
        byte[] protectedSecret,
        string label,
        MfaEnrollWriteParams write,
        CancellationToken token)
    {
        await using var cmd = database.CreateCommand(ConfirmMfaSql);
        var p = cmd.Parameters;
        p.AddWithValue("now", write.Now);
        p.AddWithValue("owner", actor);
        p.AddWithValue("rev", expectedRevision);
        p.AddWithValue("factorId", Guid.NewGuid());
        p.AddWithValue("batchId", Guid.NewGuid());
        p.AddWithValue("label", string.IsNullOrWhiteSpace(label) ? "Authenticator app" : label.Trim());
        p.AddWithValue("secret", protectedSecret);
        p.AddWithValue("step", write.MatchedStep);
        p.Add(new NpgsqlParameter("digests", NpgsqlDbType.Array | NpgsqlDbType.Bytea) { Value = write.RecoveryDigests });
        BindChanges(p, new(
            Guid.Empty, write.Now, true, ["SecurityRevisionChanged"],
            write.CurrentSessionId, ["totp", "mfa"], write.NoticeSms, write.NoticePayloads));
        await using var reader = await cmd.ExecuteReaderAsync(token);
        await reader.ReadAsync(token);
        return (reader.IsDBNull(0) ? null : reader.GetInt64(0), reader.GetBoolean(1), reader.GetBoolean(2));
    }

    internal async Task<long?> RegenerateRecoveryCodesAsync(
        Guid actor,
        long expectedRevision,
        byte[][] digests,
        DateTimeOffset now,
        CancellationToken token,
        string? currentSessionId = null)
    {
        await using var cmd = database.CreateCommand(RegenerateRecoveryCodesSql);
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("owner", actor);
        p.AddWithValue("rev", expectedRevision);
        p.AddWithValue("batchId", Guid.NewGuid());
        p.Add(new NpgsqlParameter("digests", NpgsqlDbType.Array | NpgsqlDbType.Bytea) { Value = digests });
        BindChanges(p, new(Guid.Empty, now, true, ["SecurityRevisionChanged"], currentSessionId));
        var scalar = await cmd.ExecuteScalarAsync(token);
        return scalar is long rev ? rev : null;
    }

    internal async Task<long?> RemoveAuthenticatorAsync(
        Guid actor,
        long expectedRevision,
        DateTimeOffset now,
        CancellationToken token,
        string? currentSessionId = null,
        (bool[] Sms, byte[][] Payloads)? customNotices = null)
    {
        await using var cmd = database.CreateCommand(RemoveAuthenticatorSql);
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("owner", actor);
        p.AddWithValue("rev", expectedRevision);
        BindChanges(p, new(
            Guid.Empty, now, true, ["SecurityRevisionChanged"],
            currentSessionId, null, customNotices?.Sms, customNotices?.Payloads));
        var scalar = await cmd.ExecuteScalarAsync(token);
        return scalar is long rev ? rev : null;
    }

    internal async Task<long?> RemoveSignInMethodAsync(
        RemoveMethodCommand command,
        DateTimeOffset now,
        CancellationToken token)
    {
        await using var cmd = database.CreateCommand(RemoveSignInMethodSql);
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("owner", command.AccountId);
        p.AddWithValue("rev", command.ExpectedRevision);
        p.AddWithValue("method", command.MethodKind);
        p.AddWithValue("contactId", command.ContactId ?? Guid.Empty);
        BindChanges(p, new(Guid.Empty, now, true, ["ContactChanged", "SecurityRevisionChanged"], command.CurrentSessionId));
        var scalar = await cmd.ExecuteScalarAsync(token);
        return scalar is long rev ? rev : null;
    }

    internal async Task<(long NewRevision, int RevokedSessions, string[] ClientIds)?> SignOutEverywhereAsync(
        Guid actor,
        long expectedRevision,
        DateTimeOffset now,
        CancellationToken token)
    {
        await using var cmd = database.CreateCommand(SignOutEverywhereSql);
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("owner", actor);
        p.AddWithValue("rev", expectedRevision);
        p.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        await using var reader = await cmd.ExecuteReaderAsync(token);
        if (!await reader.ReadAsync(token))
        {
            return null;
        }

        return (reader.GetInt64(0), reader.GetInt32(1), reader.GetFieldValue<string[]>(2));
    }

    private static void BindChanges(NpgsqlParameterCollection p, ChangeBinding b)
    {
        p.AddWithValue("id", b.Id);
        p.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        p.AddWithValue("rotate", b.Rotate);
        p.AddWithValue("noticeUntil", b.Now.AddHours(1));
        p.AddWithValue("events", NpgsqlDbType.Array | NpgsqlDbType.Text, b.Events);
        p.AddWithValue("currentSid", NpgsqlDbType.Varchar, (object?)b.CurrentSessionId ?? DBNull.Value);
        p.AddWithValue("addAmr", NpgsqlDbType.Array | NpgsqlDbType.Text, b.AddAmr ?? []);
        p.AddWithValue("noticeSms", NpgsqlDbType.Array | NpgsqlDbType.Boolean, b.NoticeSms ?? []);
        p.AddWithValue("noticePayloads", NpgsqlDbType.Array | NpgsqlDbType.Bytea, b.NoticePayloads ?? []);
    }

    private readonly record struct ChangeBinding(
        Guid Id,
        DateTimeOffset Now,
        bool Rotate,
        string[] Events,
        string? CurrentSessionId = null,
        string[]? AddAmr = null,
        bool[]? NoticeSms = null,
        byte[][]? NoticePayloads = null);
}

internal sealed record MfaEnrollWriteParams(
    long MatchedStep,
    byte[][] RecoveryDigests,
    DateTimeOffset Now,
    string? CurrentSessionId = null,
    bool[]? NoticeSms = null,
    byte[][]? NoticePayloads = null);
