using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Accounts;

// Single revision and security stamp writer. All credential, factor, last-method and sign-out-everywhere
// mutations lock the subject row first and commit as one atomic statement.
internal sealed class CredentialWriter(
    NpgsqlDataSource database,
    AccountLimits limits,
    AccountSecrets secrets,
    IOptions<AccountOptions> options,
    IOptions<SessionsEventsOptions>? eventsOptions = null)
{
    private TimeSpan TombstoneRetention =>
        (eventsOptions?.Value ?? new SessionsEventsOptions()).TombstoneRetention;
    private const string Consume = CredentialWriterFragments.Consume;
    private const string Consequences = CredentialWriterFragments.Consequences;
    private const string VerificationResult = CredentialWriterFragments.VerificationResult;

    internal const string Confirm = """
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
            contact_version=contact_version+CASE WHEN @purpose IN ('Change','Enrollment') THEN 1 ELSE 0 END,
            "SecurityStamp"=CASE WHEN @rotate THEN @stamp ELSE "SecurityStamp" END,
            security_revision=security_revision+CASE WHEN @rotate THEN 1 ELSE 0 END
          FROM accepted a JOIN verified v ON v.id=a.contact WHERE u."Id"=a.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision,u."ProfileVersion" AS profile_version,u.contact_version
        ),
        """;

    private const string Password = """
        WITH changed AS (
          UPDATE "AspNetUsers" SET "PasswordHash"=@hash,"PasswordEnrolledAtUtc"=@now,
            "PasswordRevokedAtUtc"=CASE WHEN "PasswordHash" IS NOT NULL THEN @now ELSE "PasswordRevokedAtUtc" END,
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now,
            "LockoutLevel"=0,"LockoutEnd"=NULL,"AccessFailedCount"=0
          WHERE "Id"=@owner AND security_revision=@rev AND "Status"='active'
          RETURNING "Id" AS actor,security_revision AS revision,"ProfileVersion" AS profile_version,contact_version
        ), reset_keys AS (
          UPDATE identity_passkey k SET revoked=@now FROM changed c
          WHERE @reset AND k.actor=c.actor AND k.revoked IS NULL RETURNING k.actor
        ), reset_audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded)
          SELECT DISTINCT actor,'passkey','revoked_by_reset',@now FROM reset_keys
        ),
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
          RETURNING u."Id" AS actor,u.security_revision AS revision,u."ProfileVersion" AS profile_version,u.contact_version
        ), recovered AS (
          UPDATE identity_cases c SET state='closed',version=version+1,updated_at=@now
          FROM changed ch JOIN identity_mfa_recovery_requirements r ON ch.actor=r.actor AND r.security_revision=@rev
          WHERE c.id=r.case_id AND c.state='enrollment_required'
          RETURNING c.actor,c.id
        ), recovery_completed AS (
          DELETE FROM identity_mfa_recovery_requirements r USING recovered c WHERE r.case_id=c.id
        ),
        """ + CredentialWriterFragments.MfaConsequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'totp','enrolled',@now FROM changed
        )
        SELECT (SELECT revision FROM changed),
          EXISTS(SELECT 1 FROM identity_feature_switches WHERE name='mfa_enrollment_available' AND enabled),
          EXISTS(SELECT 1 FROM account_factor WHERE actor=@owner AND method='totp' AND state='active')
        """ + EventOutboxSql.NotifyOutboxFromClause;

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
          RETURNING u."Id" AS actor,u.security_revision AS revision,u."ProfileVersion" AS profile_version,u.contact_version
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'recovery_codes','regenerated',@now FROM changed
        )
        SELECT revision FROM changed
        """ + EventOutboxSql.NotifyOutboxLateralJoin;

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
          RETURNING u."Id" AS actor,u.security_revision AS revision,u."ProfileVersion" AS profile_version,u.contact_version
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'totp','removed',@now FROM changed
        )
        SELECT revision FROM changed
        """ + EventOutboxSql.NotifyOutboxLateralJoin;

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
            contact_version=contact_version+CASE WHEN @method<>'password' THEN 1 ELSE 0 END,
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now
          FROM allowed a WHERE u."Id"=a.actor
          RETURNING u."Id" AS actor,u.security_revision AS revision,u."ProfileVersion" AS profile_version,u.contact_version
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,@method,'removed',@now FROM changed
        )
        SELECT revision FROM changed
        """ + EventOutboxSql.NotifyOutboxLateralJoin;

    internal const string WithdrawContactVerificationSql = WithdrawalPrefix + " u.\"PasswordHash\" IS NOT NULL " + WithdrawalEffects;
    internal const string OperatorWithdrawalSql =
        WithdrawalPrefix + " (SELECT has_password FROM admin.login_methods WHERE id=u.\"Id\") " + WithdrawalEffects;
    private const string WithdrawalPrefix = """
        WITH subject AS (
          SELECT u."Id" AS actor, u."Status" AS status,
        """;
    private const string WithdrawalEffects = """
        AS has_pw,
            (SELECT count(*) FROM public.account_contact c
             WHERE c.actor = u."Id" AND c.state = 'verified' AND c.purpose = 'login' AND c.kind = 'phone') AS phones,
            (SELECT count(*) FROM public.account_contact c
             WHERE c.actor = u."Id" AND c.state = 'verified' AND c.purpose = 'login' AND c.kind = 'email') AS emails
          FROM public."AspNetUsers" u
          WHERE u."Id" = @owner AND u."Status" IN ('active', 'disabled')
          FOR UPDATE OF u
        ), target_contact AS (
          SELECT c.id, c.kind, c.purpose
          FROM public.account_contact c
          JOIN subject s ON c.actor = s.actor
          WHERE c.id = @contactId AND c.state = 'verified'
        ), allowed AS (
          SELECT s.actor, tc.id AS contact_id,
            (tc.kind = 'email' AND tc.purpose = 'login' AND s.emails - 1 <= 0) AS clear_email_confirmed,
            (tc.kind = 'phone' AND tc.purpose = 'login' AND s.phones - 1 <= 0) AS clear_phone_confirmed
          FROM subject s
          JOIN target_contact tc ON true
          WHERE tc.purpose <> 'login'
             OR s.status = 'disabled'
             OR (tc.kind = 'email' AND ((s.emails - 1 >= 1 AND s.has_pw) OR s.phones >= 1))
             OR (tc.kind = 'phone' AND ((s.phones - 1 >= 1) OR (s.has_pw AND s.emails >= 1)))
        ), retired AS (
          UPDATE public.account_contact c
          SET state = 'retired', revision = c.revision + 1
          FROM allowed a
          WHERE c.id = a.contact_id AND c.actor = a.actor
          RETURNING c.actor
        ), changed AS (
          UPDATE public."AspNetUsers" u
          SET contact_version = u.contact_version + 1,
              security_revision = u.security_revision + 1,
              "SecurityStamp" = @stamp,
              "EmailConfirmed" = CASE WHEN a.clear_email_confirmed THEN false ELSE u."EmailConfirmed" END,
              "PhoneNumberConfirmed" = CASE WHEN a.clear_phone_confirmed THEN false ELSE u."PhoneNumberConfirmed" END,
              "UpdatedAtUtc" = @now
          FROM allowed a
          JOIN retired r ON r.actor = a.actor
          WHERE u."Id" = a.actor
          RETURNING u."Id" AS actor, u.security_revision AS revision, u."ProfileVersion" AS profile_version, u.contact_version
        ),
        """ + Consequences + """
        , audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT actor, 'contact', @auditOutcome, @now FROM changed
        )
        SELECT contact_version FROM changed
        """ + EventOutboxSql.NotifyOutboxLateralJoin;

    internal const string SignOutEverywhereSql = """
        WITH subject AS (
          SELECT u."Id" AS actor,
            (u."EmailConfirmed" OR u."PhoneNumberConfirmed" OR EXISTS (
              SELECT 1 FROM public.account_contact c
              WHERE c.actor = u."Id" AND c.state = 'verified' AND c.purpose = 'login'
            )) AS has_verified_contact
          FROM public."AspNetUsers" u
          WHERE u."Id"=@owner AND (@rev IS NULL OR u.security_revision=@rev)
            AND u."Status"=ANY(@allowed_statuses::text[])
          FOR UPDATE OF u
        ), changed AS (
          UPDATE public."AspNetUsers" u SET
            "Status"=CASE
              WHEN @next_status = 'active' AND NOT s.has_verified_contact THEN 'pending'
              ELSE COALESCE(@next_status,u."Status")
            END,
            security_revision=security_revision+1,"SecurityStamp"=@stamp,"UpdatedAtUtc"=@now
          FROM subject s WHERE u."Id"=s.actor
          RETURNING u."Id" AS actor,u."Status" AS status,u.security_revision AS revision
        )
        """ + EventOutboxSql.RevisionTransitionConsequencesFragment;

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
        p.AddWithValue("digest", secrets.Digest(Proof.Scope(purpose, proof.Id, proof.BrowserBinding), proof.Value));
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
        var needsMfa = (purpose == ProofPurpose.Phone || proof.BrowserBinding != null) && reader.GetBoolean(4);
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
            """ + EventOutboxSql.NotifyOutboxFromClause;
        await using var cmd = database.CreateCommand(sql);
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("hash", hash);
        p.AddWithValue("reset", auth.Method == nameof(ProofPurpose.Reset));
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
        var req = new RevisionTransitionWrite(
            actor, expectedRevision, ["active"], null, RevokeSessions: true, DisconnectLinks: false,
            "sign_out_everywhere", "SecurityRevisionChanged", 1, "subject", "session", "sign_out_everywhere");
        var res = await ExecuteRevisionTransitionAsync(req, now, token);
        return res is null ? null : (res.Value.Revision, res.Value.RevokedSessions, res.Value.ClientIds);
    }

    internal Task<long?> WithdrawContactVerificationAsync(
        Guid actor,
        Guid contactId,
        string auditOutcome,
        DateTimeOffset now,
        CancellationToken token) =>
        EventOutboxSql.ExecuteWithDeadlockRetryAsync(
            async () =>
            {
                await using var cmd = database.CreateCommand(WithdrawContactVerificationSql);
                BindWithdrawal(cmd, actor, contactId, auditOutcome, now, TombstoneRetention);
                var scalar = await cmd.ExecuteScalarAsync(token);
                return scalar is long version ? version : (long?)null;
            },
            token);

    internal Task<(long Revision, int RevokedSessions, string[] ClientIds, string Status)?> ExecuteRevisionTransitionAsync(
        RevisionTransitionWrite req,
        DateTimeOffset now,
        CancellationToken token) =>
        EventOutboxSql.ExecuteWithDeadlockRetryAsync(
            async () =>
            {
                await using var cmd = database.CreateCommand(SignOutEverywhereSql);
                LifecycleCommand.BindTransition(cmd, req, now, TombstoneRetention);
                await using var reader = await cmd.ExecuteReaderAsync(token);
                return await reader.ReadAsync(token)
                    ? (reader.GetInt64(0), reader.GetInt32(1), reader.GetFieldValue<string[]>(2), reader.GetString(3))
                    : ((long, int, string[], string)?)null;
            },
            token);

    internal static void BindWithdrawal(
        NpgsqlCommand cmd, Guid actor, Guid contactId, string auditOutcome, DateTimeOffset now, TimeSpan retention)
    {
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("owner", actor);
        p.AddWithValue("contactId", contactId);
        p.AddWithValue("auditOutcome", auditOutcome);
        BindChanges(p, new(
            Guid.Empty, now, true, ["VerificationWithdrawn", "SecurityRevisionChanged"],
            ExcludeNoticeContactId: contactId), retention);
    }

    private void BindChanges(NpgsqlParameterCollection p, ChangeBinding b) => BindChanges(p, b, TombstoneRetention);

    internal static void BindChanges(NpgsqlParameterCollection p, ChangeBinding b, TimeSpan retention)
    {
        p.AddWithValue("id", b.Id);
        p.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        p.AddWithValue("rotate", b.Rotate);
        p.AddWithValue("noticeUntil", b.Now.AddHours(1));
        p.AddWithValue("retainUntil", b.Now.Add(retention));
        p.AddWithValue("events", NpgsqlDbType.Array | NpgsqlDbType.Text, b.Events);
        p.AddWithValue("currentSid", NpgsqlDbType.Varchar, (object?)b.CurrentSessionId ?? DBNull.Value);
        p.AddWithValue("addAmr", NpgsqlDbType.Array | NpgsqlDbType.Text, b.AddAmr ?? []);
        p.AddWithValue("noticeSms", NpgsqlDbType.Array | NpgsqlDbType.Boolean, b.NoticeSms ?? []);
        p.AddWithValue("noticePayloads", NpgsqlDbType.Array | NpgsqlDbType.Bytea, b.NoticePayloads ?? []);
        p.AddWithValue("excludeNoticeContactId", NpgsqlDbType.Uuid, (object?)b.ExcludeNoticeContactId ?? DBNull.Value);
    }
}
