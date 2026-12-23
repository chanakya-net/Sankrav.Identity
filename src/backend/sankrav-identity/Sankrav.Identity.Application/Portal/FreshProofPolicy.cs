using ErrorOr;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Application.Portal;

public sealed record AssuranceRequirement(
    SensitiveOperation Operation,
    TimeSpan MaxAge,
    bool RequiresSecondFactorWhenEnrolled,
    string[] AllowedPrimaryMethods);

public static class FreshProofPolicy
{
    private static readonly string[] PrimaryMethods = ["password", "phone", "otp", "enrollment", "passkey"];

    public static IReadOnlyList<AssuranceRequirement> AssuranceMatrix(int recentSeconds = 300)
    {
        var window = TimeSpan.FromSeconds(Math.Max(30, recentSeconds));
        return
        [
            new(SensitiveOperation.ChangePassword, window, true, PrimaryMethods),
            new(SensitiveOperation.EstablishPassword, window, true, PrimaryMethods),
            new(SensitiveOperation.EnrollAuthenticator, window, false, PrimaryMethods),
            new(SensitiveOperation.RemoveAuthenticator, window, true, PrimaryMethods),
            new(SensitiveOperation.RegenerateRecoveryCodes, window, true, PrimaryMethods),
            new(SensitiveOperation.AddOrReplaceContact, window, true, PrimaryMethods),
            new(SensitiveOperation.RemoveSignInMethod, window, true, PrimaryMethods),
            new(SensitiveOperation.SignOutEverywhere, window, false, PrimaryMethods),
            new(SensitiveOperation.WholeAccountReview, window, true, PrimaryMethods),
        ];
    }

    public static AssuranceRequirement ForOperation(SensitiveOperation operation, int recentSeconds = 300)
    {
        var window = TimeSpan.FromSeconds(Math.Max(30, recentSeconds));
        var requireMfa = operation is not (SensitiveOperation.EnrollAuthenticator or SensitiveOperation.SignOutEverywhere);
        return new AssuranceRequirement(operation, window, requireMfa, PrimaryMethods);
    }

    // The first factor of a session. Its stored methods are lower case and in no fixed order.
    public static string FirstFactor(IReadOnlyList<string> methods)
    {
        ArgumentNullException.ThrowIfNull(methods);
        return methods.FirstOrDefault(IsPrimary) ?? (methods.Count > 0 ? methods[0] : string.Empty);
    }

    // The sign-in evidence that account commands check. They know only "password" and "Phone".
    public static Authentication RecentSignIn(AuthenticatedCookieState session)
    {
        ArgumentNullException.ThrowIfNull(session);
        var method = FirstFactor(session.Amr);
        if (IsPrimary(method))
        {
            var phone = string.Equals(method, "phone", StringComparison.OrdinalIgnoreCase);
            method = phone ? nameof(ProofPurpose.Phone) : "password";
        }

        return new Authentication(
            session.AccountId,
            session.SecurityRevision,
            method,
            session.AuthTimeUtc,
            SessionId: session.SessionId,
            Language: session.AccountLanguage);
    }

    private static bool IsPrimary(string method) => PrimaryMethods.Contains(method, StringComparer.OrdinalIgnoreCase);

    // Evaluates purely from the already-validated session/cookie row (0 extra DB round trips).
    public static ErrorOr<Success> Evaluate(
        SensitiveOperation operation,
        AuthenticatedCookieState? session,
        DateTimeOffset nowUtc,
        int recentSeconds = 300)
    {
        if (session is null)
        {
            return Errors.Portal.FreshProofRequired;
        }

        var requirement = ForOperation(operation, recentSeconds);
        var age = nowUtc - session.AuthTimeUtc;
        if (age < TimeSpan.FromSeconds(-60) || age > requirement.MaxAge)
        {
            return Errors.Portal.FreshProofRequired;
        }

        var hasPrimary = session.Amr.Any(m =>
            requirement.AllowedPrimaryMethods.Contains(m, StringComparer.OrdinalIgnoreCase));
        if (!hasPrimary)
        {
            return Errors.Portal.StrongerProofRequired;
        }

        if (requirement.RequiresSecondFactorWhenEnrolled && session.TwoFactorEnabled)
        {
            var hasSecondFactor = session.Amr.Any(m =>
                string.Equals(m, "mfa", StringComparison.OrdinalIgnoreCase)
                || string.Equals(m, "totp", StringComparison.OrdinalIgnoreCase)
                || string.Equals(m, "recovery", StringComparison.OrdinalIgnoreCase));
            if (!hasSecondFactor)
            {
                return Errors.Portal.StrongerProofRequired;
            }
        }

        return Result.Success;
    }
}
