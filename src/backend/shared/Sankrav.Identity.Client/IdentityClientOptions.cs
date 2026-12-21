using System.Text.RegularExpressions;

namespace Sankrav.Identity.Client;

public sealed class IdentityCredentialReferences
{
    public string Redemption { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string Signals { get; set; } = string.Empty;
    public string? Invitations { get; set; }
    public string Delivery { get; set; } = string.Empty;
}

public sealed class IdentityClientOptions
{
    public long BindingGeneration { get; internal set; }
    public string Issuer { get; set; } = string.Empty;
    public string Product { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string PublicOrigin { get; set; } = string.Empty;
    public string? ReceiverOrigin { get; set; }
    public string[] DeniedKeyIds { get; set; } = [];
    public string CallbackPath { get; set; } = "/auth/identity/callback";
    public string LogoutReturnPath { get; set; } = "/auth/identity/signed-out";
    public string[] Scopes { get; set; } = ["openid"];
    public string[] RequiredMethods { get; set; } = ["mfa"];
    public bool RequireVerifiedEmail { get; set; }
    public int StatusFreshnessSeconds { get; set; } = 300;
    public IdentityCredentialReferences CredentialReferences { get; set; } = new();

    public Uri CallbackUri => new(PublicOrigin.TrimEnd('/') + CallbackPath);
    public Uri LogoutReturnUri => new(PublicOrigin.TrimEnd('/') + LogoutReturnPath);

    internal string? Validate()
    {
        if (!ExactOrigin(Issuer) || !ExactOrigin(PublicOrigin) || (ReceiverOrigin is not null && !ExactOrigin(ReceiverOrigin))
            || !ValidPath(CallbackPath) || !ValidPath(LogoutReturnPath))
        {
            return "Invalid issuer, origin or callback path.";
        }
        if (!Identifier(Product) || !Identifier(ClientId) || Scopes is null || RequiredMethods is null
            || Scopes.Length is < 1 or > 3 || !Scopes.Contains("openid", StringComparer.Ordinal)
            || Scopes.Any(scope => scope is not ("openid" or "profile" or "email"))
            || Scopes.Distinct(StringComparer.Ordinal).Count() != Scopes.Length
            || RequireVerifiedEmail && !Scopes.Contains("email", StringComparer.Ordinal)
            || RequiredMethods.Length > 8
            || !RequiredMethods.All(Identifier) || StatusFreshnessSeconds is < 1 or > 300)
        {
            return "Invalid product, client, scope or authentication requirements.";
        }
        if (DeniedKeyIds is null || DeniedKeyIds.Length > 256 || !DeniedKeyIds.All(TokenValidation.ValidKeyId))
        {
            return "Invalid denied key configuration.";
        }
        if (!ValidCredentials(CredentialReferences))
        {
            return "Credential references must match the configured product and client purposes.";
        }
        return null;
    }

    private bool ValidCredentials(IdentityCredentialReferences? references) =>
        references != null && references.Redemption == $"identity--code-redemption--{ClientId}"
        && (references.Invitations == null || references.Invitations == $"identity--product-invitation--{ClientId}")
        && references.Status == $"identity--status-query--{Product}"
        && references.Signals == $"identity--product-signal--{Product}"
        && references.Delivery == $"identity--event-delivery--{Product}";

    internal static bool ExactOrigin(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == "https" && uri.UserInfo.Length == 0
        && !uri.IsLoopback && uri.AbsolutePath == "/" && uri.Query.Length == 0 && uri.Fragment.Length == 0
        && string.Equals(value, uri.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal);

    internal static bool ValidPath(string? path) => path is { Length: > 1 and <= 256 }
        && path.StartsWith('/') && !path.StartsWith("//", StringComparison.Ordinal) && !path.Contains('\\')
        && !path.Contains('%') && path.Split('/').All(part => part is not ("." or ".."))
        && path.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '/' or '-' or '_' or '.');

    private static bool Identifier(string? value) => value is { Length: > 0 and <= 90 }
        && value.All(ch => char.IsAsciiLetterLower(ch) || char.IsAsciiDigit(ch) || ch == '-');
}
