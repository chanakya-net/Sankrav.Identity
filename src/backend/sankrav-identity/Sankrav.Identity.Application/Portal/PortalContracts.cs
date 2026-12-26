using ErrorOr;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Events;

namespace Sankrav.Identity.Application.Portal;

public static class SessionModes
{
    public const string Remembered = "remembered";
    public const string Browser = "browser";
    public const string Shared = "shared";

    public static string Normalize(string? raw) =>
        raw?.Trim().ToLowerInvariant() switch
        {
            Remembered => Remembered,
            Shared => Shared,
            _ => Browser,
        };
}

public enum SensitiveOperation
{
    ChangePassword = 0,
    EstablishPassword = 1,
    EnrollAuthenticator = 2,
    RemoveAuthenticator = 3,
    RegenerateRecoveryCodes = 4,
    AddOrReplaceContact = 5,
    RemoveSignInMethod = 6,
    SignOutEverywhere = 7,
    WholeAccountReview = 8,
}

public sealed record ContactSummary(
    Guid Id,
    string Kind,
    string Value,
    string MaskedValue,
    string State,
    DateTimeOffset? VerifiedAtUtc);

public sealed record PersonalDetailsSnapshot(
    Guid AccountId,
    string DisplayName,
    string? GivenName,
    string? FamilyName,
    string Language,
    long ProfileVersion,
    long SecurityRevision,
    IReadOnlyList<ContactSummary> Contacts);

public sealed record FactorSummary(
    Guid Id,
    string Method,
    string Label,
    DateTimeOffset EnrolledAtUtc);

public sealed record SecurityAlertItem(
    Guid Id,
    string Method,
    string Outcome,
    DateTimeOffset RecordedAtUtc);

public sealed record SecurityOverviewSnapshot(
    Guid AccountId,
    bool HasPassword,
    bool TwoFactorEnabled,
    bool MfaEnrollmentAvailable,
    bool PasskeysEnabled,
    int RemainingRecoveryCodes,
    int UsableSignInMethodCount,
    IReadOnlyList<FactorSummary> ActiveFactors,
    IReadOnlyList<ContactSummary> VerifiedContacts,
    IReadOnlyList<SecurityAlertItem> Alerts,
    DateTimeOffset? NextAlertCursorTime,
    Guid? NextAlertCursorId);

public sealed record BoundProductSummary(
    string ClientId,
    string Product,
    string DisplayName,
    string? Origin,
    DateTimeOffset LastIssuedAtUtc,
    bool Revoked);

public sealed record DeviceSessionItem(
    string SessionId,
    string Mode,
    string DeviceLabel,
    DateTimeOffset AuthTimeUtc,
    DateTimeOffset LastSeenAtUtc,
    DateTimeOffset IdleExpiresAtUtc,
    DateTimeOffset AbsoluteExpiresAtUtc,
    IReadOnlyList<string> Amr,
    bool IsCurrent,
    IReadOnlyList<BoundProductSummary> BoundProducts);

public sealed record DevicesSnapshot(
    IReadOnlyList<DeviceSessionItem> Sessions,
    DateTimeOffset? NextCursorLastSeen,
    string? NextCursorSessionId,
    IReadOnlyList<ProductLinkSummary>? ProductLinks = null);

public sealed record UpdateProfileCommand(
    Guid AccountId,
    string DisplayName,
    string? GivenName,
    string? FamilyName,
    string Language);

public sealed record RemoveMethodCommand(
    Guid AccountId,
    long ExpectedRevision,
    string MethodKind,
    Guid? ContactId,
    string? CurrentSessionId = null);

public sealed record MfaEnrollmentChallenge(
    string SharedKeyBase32,
    string FormattedKey,
    string OtpAuthUri,
    string InlineQrSvg);

public sealed record MfaEnrollmentConfirmation(
    long NewSecurityRevision,
    IReadOnlyList<string> RecoveryCodes);

public sealed record SessionIssueRequest(
    string SessionId,
    string Mode,
    string DeviceLabel,
    long? ExpectedRevision = null);

public sealed record NoticeRecipient(string Kind, string Address);

public sealed record MfaNoticeContext(string Language, IReadOnlyList<NoticeRecipient> Recipients);

public sealed record MfaVerificationOutcome(
    Guid AccountId,
    long SecurityRevision,
    string[] Amr,
    int? RemainingRecoveryCodes,
    DateTimeOffset AuthenticatedAtUtc,
    ProviderSessionRecord? CreatedSession = null);

public sealed record CreateSessionCommand(
    Guid AccountId,
    string SessionId,
    long SecurityRevision,
    IReadOnlyList<string> Amr,
    string Mode,
    string DeviceLabel);

public sealed record SignOutEverywhereResult(
    long NewSecurityRevision,
    int RevokedSessions,
    IReadOnlyList<string> PendingProductNames,
    IReadOnlyList<string>? PendingClientIds = null);

public interface IPortalOperations
{
    Task<ErrorOr<PersonalDetailsSnapshot>> GetPersonalDetailsAsync(Guid accountId, CancellationToken ct);
    Task<ErrorOr<long>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken ct);
    Task<ErrorOr<SecurityOverviewSnapshot>> GetSecurityOverviewAsync(
        Guid accountId,
        DateTimeOffset? beforeRecordedUtc,
        Guid? beforeId,
        CancellationToken ct);
    Task<ErrorOr<long>> RemoveSignInMethodAsync(RemoveMethodCommand command, CancellationToken ct);
}

public sealed record ConfirmMfaEnrollmentRequest(
    Guid AccountId,
    long ExpectedRevision,
    string SharedKeyBase32,
    string Code,
    string Label,
    string? CurrentSessionId = null,
    MfaNoticeContext? Notices = null);

public interface IMfaOperations
{
    MfaEnrollmentChallenge BeginEnrollment(string accountLabel, string issuer);
    Task<ErrorOr<MfaEnrollmentConfirmation>> ConfirmEnrollmentAsync(
        ConfirmMfaEnrollmentRequest request,
        CancellationToken ct);
    Task<ErrorOr<MfaVerificationOutcome>> VerifyTotpChallengeAsync(
        Guid accountId,
        string firstFactorMethod,
        string code,
        RequestOrigin origin,
        CancellationToken ct,
        SessionIssueRequest? issueSession = null);
    Task<ErrorOr<MfaVerificationOutcome>> VerifyRecoveryCodeAsync(
        Guid accountId,
        string firstFactorMethod,
        string recoveryCode,
        RequestOrigin origin,
        CancellationToken ct,
        SessionIssueRequest? issueSession = null);
    Task<ErrorOr<MfaEnrollmentConfirmation>> RegenerateRecoveryCodesAsync(
        Guid accountId,
        long expectedRevision,
        CancellationToken ct,
        string? currentSessionId = null);
    Task<ErrorOr<long>> RemoveAuthenticatorAsync(
        Guid accountId,
        long expectedRevision,
        CancellationToken ct,
        string? currentSessionId = null,
        MfaNoticeContext? notices = null);
}

public interface ISessionService
{
    Task<ErrorOr<ProviderSessionRecord>> CreateSessionAsync(CreateSessionCommand command, CancellationToken ct);
    Task<ErrorOr<Success>> UpgradeSessionAssuranceAsync(
        string sessionId,
        Guid accountId,
        long securityRevision,
        IReadOnlyList<string> amr,
        CancellationToken ct);
    Task<ErrorOr<DevicesSnapshot>> GetDevicesAsync(
        Guid accountId,
        string currentSessionId,
        DateTimeOffset? beforeLastSeenUtc,
        string? beforeSessionId,
        CancellationToken ct);
    Task<ErrorOr<Success>> SignOutSessionAsync(
        Guid accountId,
        string targetSessionId,
        string reason,
        CancellationToken ct,
        string? originProduct = null, string? originClient = null);
    Task<ErrorOr<SignOutEverywhereResult>> SignOutEverywhereAsync(
        Guid accountId,
        long expectedRevision,
        CancellationToken ct);
}

public sealed record ProviderSessionRecord(
    string SessionId,
    string Mode,
    DateTimeOffset AuthTimeUtc,
    DateTimeOffset IdleExpiresAtUtc,
    DateTimeOffset AbsoluteExpiresAtUtc,
    IReadOnlyList<string> Amr);

public static class ContactMasker
{
    public static string Mask(string kind, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        return string.Equals(kind, "phone", StringComparison.OrdinalIgnoreCase)
            ? MaskPhone(value.Trim())
            : MaskEmail(value.Trim());
    }

    public static string MaskEmail(string email)
    {
        ArgumentNullException.ThrowIfNull(email);
        var at = email.IndexOf('@', StringComparison.Ordinal);
        if (at <= 0 || at >= email.Length - 1)
        {
            return "***";
        }

        var local = email[..at];
        var domain = email[(at + 1)..];
        var visiblePrefix = local.Length <= 2 ? local[..1] : $"{local[0]}***{local[^1]}";
        if (local.Length == 2)
        {
            visiblePrefix = $"{local[0]}***";
        }

        return $"{visiblePrefix}@{domain}";
    }

    public static string MaskPhone(string phone)
    {
        ArgumentNullException.ThrowIfNull(phone);
        if (phone.Length <= 4)
        {
            return "••••";
        }

        var prefix = phone.StartsWith('+') && phone.Length > 6 ? phone[..3] : string.Empty;
        var suffix = phone[^4..];
        return string.IsNullOrEmpty(prefix) ? $"•••• {suffix}" : $"{prefix} ••••• {suffix}";
    }
}
