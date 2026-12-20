namespace Sankrav.Identity.Application.Oidc;

public sealed record AuthenticatedCookieState(
    Guid AccountId,
    string SessionId,
    DateTimeOffset AuthTimeUtc,
    IReadOnlyList<string> Amr,
    long SecurityRevision,
    bool EmailVerified,
    bool ClientBindingRevoked = false,
    bool HasActiveClientBinding = true,
    bool TwoFactorEnabled = false,
    string SessionMode = "browser",
    string? DisplayName = null,
    string? MaskedIdentifier = null,
    string? AccountLanguage = null,
    bool HasPassword = true,
    string? VerifiedEmail = null,
    string? VerifiedPhone = null);

public sealed record InteractionRequest(
    string? Prompt,
    long? MaxAgeSeconds,
    IReadOnlyList<string> RequiredMethods,
    bool RequireVerifiedEmail,
    string? LoginHint,
    string? UiLocales,
    DateTimeOffset? ReauthenticatedAfterUtc = null,
    bool SharedDeviceMode = false,
    bool ContinueConfirmed = false,
    bool MandatoryMfa = false);

public enum InteractionOutcome
{
    AllowIssue = 0,
    RequireFreshSignIn = 1,
    RequireVerifiedEmail = 2,
    RejectInteractionRequired = 3,
    RejectContactRequired = 4,
    RejectUnmetRequirements = 5,
    RequireContinueAs = 6,
    RequireStepUp = 7,
    RequireMfaEnrollment = 8,
}

public static class AuthorizationInteractionPolicy
{
    public static InteractionOutcome Evaluate(
        InteractionRequest request,
        AuthenticatedCookieState? cookie,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(request);
        var prompts = ParseTokens(request.Prompt);
        var promptNone = prompts.Contains("none");
        var hasFreshReauth = HasFreshReauth(request, cookie);

        if (cookie is null || RequiresSignIn(request, cookie, prompts, hasFreshReauth, nowUtc))
        {
            return promptNone ? InteractionOutcome.RejectInteractionRequired : InteractionOutcome.RequireFreshSignIn;
        }

        if (request.MandatoryMfa && !HasMfa(cookie.Amr))
        {
            if (promptNone || hasFreshReauth && cookie.TwoFactorEnabled)
            {
                return InteractionOutcome.RejectUnmetRequirements;
            }
            return cookie.TwoFactorEnabled
                ? InteractionOutcome.RequireStepUp
                : InteractionOutcome.RequireMfaEnrollment;
        }

        if (request.RequiredMethods.Count > 0 && !SatisfiesMethods(cookie.Amr, request.RequiredMethods))
        {
            return EvaluateMissingMethods(cookie, promptNone, hasFreshReauth);
        }

        if (request.RequireVerifiedEmail && !cookie.EmailVerified)
        {
            return promptNone
                ? InteractionOutcome.RejectContactRequired
                : InteractionOutcome.RequireVerifiedEmail;
        }

        if ((prompts.Contains("select_account") || !cookie.HasActiveClientBinding)
            && !request.ContinueConfirmed
            && !hasFreshReauth)
        {
            return promptNone ? InteractionOutcome.RejectInteractionRequired : InteractionOutcome.RequireContinueAs;
        }

        return InteractionOutcome.AllowIssue;
    }

    public static bool HasMfa(IReadOnlyList<string> methods) =>
        methods.Contains("mfa", StringComparer.Ordinal)
        && (methods.Contains("totp", StringComparer.Ordinal) || methods.Contains("recovery", StringComparer.Ordinal));

    private static bool HasFreshReauth(InteractionRequest request, AuthenticatedCookieState? cookie) =>
        cookie is not null
        && request.ReauthenticatedAfterUtc.HasValue
        && cookie.AuthTimeUtc >= request.ReauthenticatedAfterUtc.Value;

    private static bool RequiresSignIn(
        InteractionRequest request,
        AuthenticatedCookieState cookie,
        HashSet<string> prompts,
        bool hasFreshReauth,
        DateTimeOffset nowUtc)
    {
        if (cookie.ClientBindingRevoked)
        {
            return true;
        }

        var isShared = request.SharedDeviceMode
            || string.Equals(cookie.SessionMode, "shared", StringComparison.OrdinalIgnoreCase);
        if ((prompts.Contains("login") || isShared) && !hasFreshReauth)
        {
            return true;
        }

        if (!request.MaxAgeSeconds.HasValue)
        {
            return false;
        }

        if (request.MaxAgeSeconds.Value <= 0)
        {
            return !hasFreshReauth;
        }

        var ageSeconds = (nowUtc - cookie.AuthTimeUtc).TotalSeconds;
        return ageSeconds > request.MaxAgeSeconds.Value;
    }

    private static InteractionOutcome EvaluateMissingMethods(
        AuthenticatedCookieState cookie,
        bool promptNone,
        bool hasFreshReauth)
    {
        if (promptNone || hasFreshReauth)
        {
            return InteractionOutcome.RejectUnmetRequirements;
        }

        return cookie.TwoFactorEnabled
            ? InteractionOutcome.RequireStepUp
            : InteractionOutcome.RequireFreshSignIn;
    }

    private static HashSet<string> ParseTokens(string? raw)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return result;
        }

        foreach (var token in raw.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            result.Add(token);
        }

        return result;
    }

    private static bool SatisfiesMethods(IReadOnlyList<string> actual, IReadOnlyList<string> required)
    {
        foreach (var needed in required)
        {
            if (string.IsNullOrWhiteSpace(needed))
            {
                continue;
            }

            if (!actual.Any(m => string.Equals(m, needed.Trim(), StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
        }

        return true;
    }
}
