using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Application.Oidc;

public sealed record AccountClaimsSnapshot(
    Guid AccountId,
    long SecurityRevision,
    string? DisplayName,
    string? Email,
    bool EmailVerified,
    string? PhoneNumber,
    bool PhoneNumberVerified);

public sealed record BuiltIdentityClaims(
    string Subject,
    string SessionId,
    long AuthTimeUnixSeconds,
    string[] Amr,
    long SecurityRevision,
    string? Name,
    string? Email,
    bool? EmailVerified,
    string? PhoneNumber,
    bool? PhoneNumberVerified,
    string[] GrantedScopes);

public sealed class OidcClaimsBuilder(ISubjectProvider subjectProvider)
{
    public static readonly IReadOnlySet<string> ForbiddenClaimTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "tenant_id",
        "role",
        "roles",
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
        "membership",
        "memberships",
        "subscription",
        "subscriptions",
        "licence",
        "license",
        "admin",
        "is_admin",
        "shop_id",
        "workshop_id",
        "permissions",
        "groups",
    };

    public static bool IsForbiddenClaim(string claimType) =>
        !string.IsNullOrWhiteSpace(claimType) && ForbiddenClaimTypes.Contains(claimType.Trim());

    public static ErrorOr<Success> GuardClaimTypes(IEnumerable<string> claimTypes)
    {
        ArgumentNullException.ThrowIfNull(claimTypes);
        foreach (var type in claimTypes)
        {
            if (IsForbiddenClaim(type))
            {
                return Errors.Oidc.ForbiddenClaimAttempt;
            }
        }

        return Result.Success;
    }

    public ErrorOr<BuiltIdentityClaims> Build(
        AccountClaimsSnapshot account,
        ProviderSession session,
        ClientRegistration client,
        IReadOnlySet<string> requestedScopes)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(requestedScopes);

        if (account.SecurityRevision < 1)
        {
            return Errors.Oidc.StaleRevision;
        }

        var granted = requestedScopes
            .Where(client.AllowsScope)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        if (Array.IndexOf(granted, "openid") < 0)
        {
            return Errors.Oidc.InvalidProtocolRequest;
        }

        var sub = subjectProvider.GetSubject(account.AccountId);
        var hasProfile = Array.IndexOf(granted, "profile") >= 0;
        var hasEmail = Array.IndexOf(granted, "email") >= 0;
        var hasPhone = Array.IndexOf(granted, "phone") >= 0;

        var name = hasProfile && !string.IsNullOrWhiteSpace(account.DisplayName)
            ? account.DisplayName.Trim()
            : null;

        // Verification state is explicit; absent means unverified. Unverified contact never appears as verified.
        string? email = null;
        bool? emailVerified = null;
        if (hasEmail && account.EmailVerified && !string.IsNullOrWhiteSpace(account.Email))
        {
            email = account.Email.Trim();
            emailVerified = true;
        }

        string? phone = null;
        bool? phoneVerified = null;
        if (hasPhone && account.PhoneNumberVerified && !string.IsNullOrWhiteSpace(account.PhoneNumber))
        {
            phone = account.PhoneNumber.Trim();
            phoneVerified = true;
        }

        return new BuiltIdentityClaims(
            sub,
            session.SessionId,
            session.AuthTimeUtc.ToUnixTimeSeconds(),
            [.. session.Amr],
            account.SecurityRevision,
            name,
            email,
            emailVerified,
            phone,
            phoneVerified,
            granted);
    }
}
