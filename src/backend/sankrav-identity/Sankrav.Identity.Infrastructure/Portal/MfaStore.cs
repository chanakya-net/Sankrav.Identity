using System.Security.Cryptography;
using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Portal;

internal sealed class MfaStore(
    AccountLimits limits,
    AccountSecrets secrets,
    CredentialWriter credentials,
    IOptions<PortalOptions> portalOptions,
    IPortalLocalizer localizer,
    TimeProvider clock) : IMfaOperations
{
    internal const string ConsumeRecoveryCodeSql = MfaSql.ConsumeRecoveryCode;

    public MfaEnrollmentChallenge BeginEnrollment(string accountLabel, string issuer)
    {
        var cfg = portalOptions.Value;
        var secret = TotpAlgorithm.GenerateSecretBase32();
        var formatted = TotpAlgorithm.FormatKeyForDisplay(secret);
        var effectiveIssuer = string.IsNullOrWhiteSpace(issuer) ? cfg.AuthenticatorIssuer : issuer.Trim();
        var uri = TotpAlgorithm.BuildOtpAuthUri(effectiveIssuer, accountLabel, secret, cfg.TotpDigits, cfg.TotpStepSeconds);
        var svg = InlineQrSvgRenderer.RenderSvg(uri);
        return new MfaEnrollmentChallenge(secret, formatted, uri, svg);
    }

    public async Task<ErrorOr<MfaEnrollmentConfirmation>> ConfirmEnrollmentAsync(
        ConfirmMfaEnrollmentRequest request,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var cfg = portalOptions.Value;
        var now = clock.GetUtcNow();
        var totpParams = new TotpParameters(cfg.TotpDigits, cfg.TotpStepSeconds, cfg.TotpDriftSteps);
        if (!TotpAlgorithm.TryVerifyCode(request.SharedKeyBase32, request.Code, now, null, out var matchedStep, totpParams))
        {
            RecordMfa("enroll", "invalid_code");
            return Errors.Portal.InvalidMfaCode;
        }

        var recoveryCodes = TotpAlgorithm.GenerateRecoveryCodes(Math.Max(1, cfg.RecoveryCodeCount));
        var digests = HashRecoveryCodes(request.AccountId, recoveryCodes);
        var protectedSecret = secrets.ProtectFactorSecret(request.SharedKeyBase32);

        try
        {
            var noticeCtx = request.Notices ?? await LoadNoticeContextAsync(request.AccountId, ct);
            var (nSms, nPayloads) = BuildSealedNotices(noticeCtx, NotificationTemplateKind.FactorAddedNotice);
            var (newRev, enabled, already) = await credentials.ConfirmMfaEnrollmentAsync(
                request.AccountId,
                request.ExpectedRevision,
                protectedSecret,
                request.Label,
                new MfaEnrollWriteParams(matchedStep, digests, now, request.CurrentSessionId, nSms, nPayloads),
                ct);
            if (!newRev.HasValue)
            {
                if (!enabled)
                {
                    return Errors.Portal.MfaEnrollmentDisabled;
                }

                return already ? Errors.Portal.MfaAlreadyEnrolled : Errors.Account.Restart;
            }

            RecordMfa("enroll", "enrolled");
            return new MfaEnrollmentConfirmation(newRev.Value, recoveryCodes);
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return Errors.Portal.MfaAlreadyEnrolled;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<MfaVerificationOutcome>> VerifyTotpChallengeAsync(
        Guid accountId,
        string firstFactorMethod,
        string code,
        RequestOrigin origin,
        CancellationToken ct,
        SessionIssueRequest? issueSession = null)
    {
        var now = clock.GetUtcNow();
        var cfg = portalOptions.Value;
        try
        {
            await using var readCmd = limits.Database.CreateCommand(MfaSql.ReadFactorWithLimits);
            limits.Bind(readCmd, $"mfa:{accountId:N}", origin, now, null);
            readCmd.Parameters.AddWithValue("actor", accountId);

            await using var reader = await readCmd.ExecuteReaderAsync(ct);
            await reader.ReadAsync(ct);
            if (!reader.GetBoolean(0))
            {
                RecordMfa("challenge", "limited");
                return Errors.Account.Unavailable;
            }

            if (reader.IsDBNull(1) || reader.IsDBNull(2) || !reader.GetBoolean(6)
                || !string.Equals(reader.GetString(5), "active", StringComparison.Ordinal))
            {
                return Errors.Portal.MfaNotEnrolled;
            }

            if (reader.GetBoolean(7))
            {
                RecordMfa("challenge", "lockout");
                return ReadLockoutError(reader, 8);
            }

            var factorId = reader.GetGuid(1);
            var protectedSecret = reader.GetFieldValue<byte[]>(2);
            var lastStep = reader.IsDBNull(3) ? (long?)null : reader.GetInt64(3);
            var revision = reader.GetInt64(4);
            if (issueSession?.ExpectedRevision is { } expectedRev && expectedRev != revision)
            {
                RecordMfa("challenge", "stale_revision");
                return Errors.Account.Restart;
            }

            var base32 = secrets.UnprotectFactorSecret(protectedSecret);
            var totpParams = new TotpParameters(cfg.TotpDigits, cfg.TotpStepSeconds, cfg.TotpDriftSteps);
            var valid = TotpAlgorithm.TryVerifyCode(base32, code, now, lastStep, out var matchedStep, totpParams);
            var amr = BuildMfaAmr(firstFactorMethod, "totp");

            await using var writeCmd = limits.Database.CreateCommand(MfaSql.RecordTotpOutcome);
            writeCmd.Parameters.AddWithValue("valid", valid);
            writeCmd.Parameters.AddWithValue("step", matchedStep);
            writeCmd.Parameters.AddWithValue("factorId", factorId);
            writeCmd.Parameters.AddWithValue("actor", accountId);
            writeCmd.Parameters.AddWithValue("now", now);
            writeCmd.Parameters.AddWithValue("threshold", limits.Settings.LockoutAttempts);
            writeCmd.Parameters.AddWithValue("lockoutDuration", TimeSpan.FromMinutes(limits.Settings.LockoutMinutes));
            var sessionRecord = BindSessionParams(writeCmd, issueSession, revision, amr, now, cfg);
            await using var outcomeReader = await writeCmd.ExecuteReaderAsync(ct);
            await outcomeReader.ReadAsync(ct);
            var accepted = outcomeReader.GetBoolean(0);
            var lockedUntil = outcomeReader.IsDBNull(1) ? (DateTimeOffset?)null : outcomeReader.GetFieldValue<DateTimeOffset>(1);
            if (!accepted)
            {
                RecordMfa("challenge", lockedUntil.HasValue ? "lockout" : "rejected");
                return lockedUntil is { } until ? Errors.Portal.MfaLockedOutUntil(until) : Errors.Portal.InvalidMfaCode;
            }

            RecordMfa("challenge", "accepted");
            return new MfaVerificationOutcome(accountId, revision, amr, null, now, sessionRecord);
        }
        catch (Exception ex) when (ex is NpgsqlException or CryptographicException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<MfaVerificationOutcome>> VerifyRecoveryCodeAsync(
        Guid accountId,
        string firstFactorMethod,
        string recoveryCode,
        RequestOrigin origin,
        CancellationToken ct,
        SessionIssueRequest? issueSession = null)
    {
        var now = clock.GetUtcNow();
        var cfg = portalOptions.Value;
        var normalized = TotpAlgorithm.NormalizeRecoveryCode(recoveryCode);
        var digest = secrets.Digest($"recovery:{accountId:N}", normalized);
        try
        {
            await using var consumeCmd = limits.Database.CreateCommand(MfaSql.ConsumeRecoveryCode);
            limits.Bind(consumeCmd, $"recovery:{accountId:N}", origin, now, null);
            consumeCmd.Parameters.AddWithValue("actor", accountId);
            consumeCmd.Parameters.AddWithValue("digest", digest);
            consumeCmd.Parameters.AddWithValue(
                "expectedRev",
                NpgsqlDbType.Bigint,
                (object?)issueSession?.ExpectedRevision ?? DBNull.Value);

            await using var reader = await consumeCmd.ExecuteReaderAsync(ct);
            await reader.ReadAsync(ct);
            if (!reader.GetBoolean(0))
            {
                return Errors.Account.Unavailable;
            }

            if (reader.GetBoolean(4))
            {
                RecordMfa("recovery", "lockout");
                return ReadLockoutError(reader, 8);
            }

            var currentRev = reader.GetInt64(5);
            if (issueSession?.ExpectedRevision is { } expectedRev && expectedRev != currentRev)
            {
                RecordMfa("recovery", "stale_revision");
                return Errors.Account.Restart;
            }

            var ok = reader.GetBoolean(1);
            var revision = reader.IsDBNull(2) ? currentRev : reader.GetInt64(2);
            var remaining = reader.IsDBNull(3) ? 0 : reader.GetInt32(3);
            var lang = reader.IsDBNull(6) ? null : reader.GetString(6);
            var rawContacts = reader.GetFieldValue<string[]>(7);
            var (nSms, nPayloads) = ok
                ? BuildSealedNotices(ParseNoticeContext(lang, rawContacts), NotificationTemplateKind.RecoveryCodeUsedNotice)
                : (Array.Empty<bool>(), Array.Empty<byte[]>());
            var amr = BuildMfaAmr(firstFactorMethod, "recovery");

            await using var outcomeCmd = limits.Database.CreateCommand(MfaSql.RecordRecoveryOutcome);
            outcomeCmd.Parameters.AddWithValue("actor", accountId);
            outcomeCmd.Parameters.AddWithValue("now", now);
            outcomeCmd.Parameters.AddWithValue("notify", ok);
            outcomeCmd.Parameters.AddWithValue("noticeUntil", now.AddHours(1));
            outcomeCmd.Parameters.AddWithValue("threshold", limits.Settings.LockoutAttempts);
            outcomeCmd.Parameters.AddWithValue("lockoutDuration", TimeSpan.FromMinutes(limits.Settings.LockoutMinutes));
            outcomeCmd.Parameters.AddWithValue("noticeSms", NpgsqlDbType.Array | NpgsqlDbType.Boolean, nSms);
            outcomeCmd.Parameters.AddWithValue("noticePayloads", NpgsqlDbType.Array | NpgsqlDbType.Bytea, nPayloads);
            var sessionRecord = BindSessionParams(outcomeCmd, ok ? issueSession : null, revision, amr, now, cfg);
            var lockedUntil = ToDateTimeOffset(await outcomeCmd.ExecuteScalarAsync(ct));

            if (!ok)
            {
                RecordMfa("recovery", lockedUntil.HasValue ? "lockout" : "rejected");
                return lockedUntil is { } until ? Errors.Portal.MfaLockedOutUntil(until) : Errors.Portal.InvalidRecoveryCode;
            }

            RecordMfa("recovery", "accepted");
            return new MfaVerificationOutcome(accountId, revision, amr, remaining, now, sessionRecord);
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<MfaEnrollmentConfirmation>> RegenerateRecoveryCodesAsync(
        Guid accountId,
        long expectedRevision,
        CancellationToken ct,
        string? currentSessionId = null)
    {
        var now = clock.GetUtcNow();
        var codes = TotpAlgorithm.GenerateRecoveryCodes(Math.Max(1, portalOptions.Value.RecoveryCodeCount));
        var digests = HashRecoveryCodes(accountId, codes);
        try
        {
            var newRev = await credentials.RegenerateRecoveryCodesAsync(
                accountId,
                expectedRevision,
                digests,
                now,
                ct,
                currentSessionId);
            return newRev.HasValue
                ? new MfaEnrollmentConfirmation(newRev.Value, codes)
                : Errors.Portal.MfaNotEnrolled;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<long>> RemoveAuthenticatorAsync(
        Guid accountId,
        long expectedRevision,
        CancellationToken ct,
        string? currentSessionId = null,
        MfaNoticeContext? notices = null)
    {
        try
        {
            var noticeCtx = notices ?? await LoadNoticeContextAsync(accountId, ct);
            var sealedNotices = BuildSealedNotices(noticeCtx, NotificationTemplateKind.FactorRemovedNotice);
            var newRev = await credentials.RemoveAuthenticatorAsync(
                accountId,
                expectedRevision,
                clock.GetUtcNow(),
                ct,
                currentSessionId,
                sealedNotices);
            return newRev.HasValue ? newRev.Value : Errors.Portal.MfaNotEnrolled;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    private async Task<MfaNoticeContext?> LoadNoticeContextAsync(Guid actorId, CancellationToken ct)
    {
        await using var cmd = limits.Database.CreateCommand(MfaSql.ReadNoticeTargets);
        cmd.Parameters.AddWithValue("actor", actorId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return null;
        }

        var lang = r.IsDBNull(0) ? null : r.GetString(0);
        return ParseNoticeContext(lang, r.GetFieldValue<string[]>(1));
    }

    private static MfaNoticeContext ParseNoticeContext(string? language, string[] raw)
    {
        var list = new List<NoticeRecipient>(raw.Length);
        foreach (var entry in raw)
        {
            var sep = entry.IndexOf('|', StringComparison.Ordinal);
            if (sep > 0 && sep < entry.Length - 1)
            {
                list.Add(new NoticeRecipient(entry[..sep], entry[(sep + 1)..]));
            }
        }

        return new MfaNoticeContext(language ?? "en-IN", list);
    }

    private (bool[] Sms, byte[][] Payloads) BuildSealedNotices(MfaNoticeContext? ctx, NotificationTemplateKind kind)
    {
        if (ctx is null || ctx.Recipients.Count == 0)
        {
            return ([], []);
        }

        var locale = localizer.Negotiate(ctx.Language, null, null);
        var text = localizer.RenderNotification(locale, kind);
        var sms = new bool[ctx.Recipients.Count];
        var payloads = new byte[ctx.Recipients.Count][];
        for (var i = 0; i < ctx.Recipients.Count; i++)
        {
            sms[i] = string.Equals(ctx.Recipients[i].Kind, "phone", StringComparison.OrdinalIgnoreCase);
            payloads[i] = secrets.Seal(ctx.Recipients[i].Address, text);
        }

        return (sms, payloads);
    }

    private static ProviderSessionRecord? BindSessionParams(
        NpgsqlCommand cmd,
        SessionIssueRequest? issue,
        long revision,
        string[] amr,
        DateTimeOffset now,
        PortalOptions cfg)
    {
        var mode = SessionModes.Normalize(issue?.Mode);
        var idle = mode == SessionModes.Remembered
            ? now.AddDays(Math.Max(1, cfg.RememberedIdleDays))
            : now.AddHours(Math.Max(1, cfg.BrowserAbsoluteHours));
        var abs = mode == SessionModes.Remembered
            ? now.AddDays(Math.Max(1, cfg.RememberedAbsoluteDays))
            : now.AddHours(Math.Max(1, cfg.BrowserAbsoluteHours));
        var p = cmd.Parameters;
        p.AddWithValue("sid", NpgsqlDbType.Varchar, (object?)issue?.SessionId ?? DBNull.Value);
        p.Add(new NpgsqlParameter("amr", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = amr });
        p.AddWithValue("mode", mode);
        p.AddWithValue("device", issue?.DeviceLabel ?? string.Empty);
        p.AddWithValue("idle_exp", idle);
        p.AddWithValue("abs_exp", abs);
        p.AddWithValue("rev", revision > 0 ? revision : 1L);
        return issue is null ? null : new ProviderSessionRecord(issue.SessionId, mode, now, idle, abs, amr);
    }

    private byte[][] HashRecoveryCodes(Guid accountId, string[] codes)
    {
        var scope = $"recovery:{accountId:N}";
        var digests = new byte[codes.Length][];
        for (var i = 0; i < codes.Length; i++)
        {
            digests[i] = secrets.Digest(scope, TotpAlgorithm.NormalizeRecoveryCode(codes[i]));
        }

        return digests;
    }

    private static Error ReadLockoutError(NpgsqlDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal)
            ? Errors.Portal.MfaLockedOut
            : Errors.Portal.MfaLockedOutUntil(reader.GetFieldValue<DateTimeOffset>(ordinal));

    private static DateTimeOffset? ToDateTimeOffset(object? value) =>
        value is DateTimeOffset dto ? dto
            : value is DateTime dt ? new DateTimeOffset(dt, TimeSpan.Zero) : null;

    private static void RecordMfa(string action, string outcome) =>
        IdentityTelemetry.PortalMfaCounter.Add(
            1,
            new KeyValuePair<string, object?>("action", action),
            new KeyValuePair<string, object?>("outcome", outcome));

    private static string[] BuildMfaAmr(string firstFactor, string secondFactor)
    {
        var normalizedFirst = string.IsNullOrWhiteSpace(firstFactor) ? "password" : firstFactor.Trim().ToLowerInvariant();
        return new[] { normalizedFirst, secondFactor, "mfa" }
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }
}
