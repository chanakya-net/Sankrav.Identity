namespace Sankrav.Identity.Application.Oidc;

public sealed record AuthenticatedCookieState(
    Guid AccountId,
    string SessionId,
    DateTimeOffset AuthTimeUtc,
    IReadOnlyList<string> Amr,
    long SecurityRevision,
    bool EmailVerified,
    bool ClientBindingRevoked = false);

public sealed record InteractionRequest(
    string? Prompt,
    long? MaxAgeSeconds,
    IReadOnlyList<string> RequiredMethods,
    bool RequireVerifiedEmail,
    string? LoginHint,
    string? UiLocales,
    DateTimeOffset? ReauthenticatedAfterUtc = null);

public enum InteractionOutcome
{
    AllowIssue = 0,
    RequireFreshSignIn = 1,
    RequireVerifiedEmail = 2,
    RejectInteractionRequired = 3,
    RejectContactRequired = 4,
    RejectUnmetRequirements = 5,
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
        var promptLogin = prompts.Contains("login");
        var hasFreshReauth = cookie is not null
            && request.ReauthenticatedAfterUtc.HasValue
            && cookie.AuthTimeUtc >= request.ReauthenticatedAfterUtc.Value;

        if (cookie is null || cookie.ClientBindingRevoked || (promptLogin && !hasFreshReauth))
        {
            return promptNone ? InteractionOutcome.RejectInteractionRequired : InteractionOutcome.RequireFreshSignIn;
        }

        if (request.MaxAgeSeconds.HasValue && !hasFreshReauth)
        {
            var ageSeconds = (nowUtc - cookie.AuthTimeUtc).TotalSeconds;
            if (request.MaxAgeSeconds.Value <= 0 || ageSeconds > request.MaxAgeSeconds.Value)
            {
                return promptNone ? InteractionOutcome.RejectInteractionRequired : InteractionOutcome.RequireFreshSignIn;
            }
        }

        if (request.RequiredMethods.Count > 0 && !SatisfiesMethods(cookie.Amr, request.RequiredMethods))
        {
            if (promptNone || hasFreshReauth)
            {
                return InteractionOutcome.RejectUnmetRequirements;
            }

            return InteractionOutcome.RequireFreshSignIn;
        }

        if (request.RequireVerifiedEmail && !cookie.EmailVerified)
        {
            return promptNone || hasFreshReauth
                ? InteractionOutcome.RejectContactRequired
                : InteractionOutcome.RequireVerifiedEmail;
        }

        return InteractionOutcome.AllowIssue;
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
