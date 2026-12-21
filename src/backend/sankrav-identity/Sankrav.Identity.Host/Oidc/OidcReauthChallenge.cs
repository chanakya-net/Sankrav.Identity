using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Host.Oidc;

internal static class OidcReauthChallenge
{
    private const string CookieName = "Sankrav.Oidc.Reauth";
    private const string Purpose = "Sankrav.Identity.Oidc.ReauthChallenge.v2";
    private const string ContinueCookieName = "Sankrav.Oidc.Continue";
    private const string ContinuePurpose = "Sankrav.Identity.Oidc.ContinueAs.v1";

    public static void Issue(
        HttpContext http,
        string clientId,
        string state,
        string? priorSessionId,
        DateTimeOffset nowUtc)
    {
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose);
        var payload = string.Join(
            '|',
            clientId,
            HashState(state),
            string.IsNullOrWhiteSpace(priorSessionId) ? "none" : priorSessionId,
            nowUtc.UtcTicks.ToString(CultureInfo.InvariantCulture));
        http.Response.Cookies.Append(
            CookieName,
            protector.Protect(payload),
            BuildCookieOptions(http));
    }

    public static DateTimeOffset? ConsumeIfFreshReauth(
        HttpContext http,
        string clientId,
        string state,
        AuthenticatedCookieState? cookie,
        DateTimeOffset nowUtc)
    {
        if (!http.Request.Cookies.TryGetValue(CookieName, out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        // Always clear the single-use challenge cookie on return.
        DeleteCookie(http, CookieName);
        if (cookie is null || !TryUnprotect(http, Purpose, raw, out var unprotected))
        {
            return null;
        }

        var parts = unprotected.Split('|');
        if (parts.Length != 4
            || !string.Equals(parts[0], clientId, StringComparison.Ordinal)
            || !string.Equals(parts[1], HashState(state), StringComparison.Ordinal)
            || !long.TryParse(parts[3], CultureInfo.InvariantCulture, out var requestedTicks)
            || requestedTicks <= 0 || requestedTicks > nowUtc.UtcTicks)
        {
            return null;
        }

        var requestedAt = new DateTimeOffset(requestedTicks, TimeSpan.Zero);
        // Fresh proof is tied to the initiating request and a bounded actual authentication interval.
        if (nowUtc - requestedAt > TimeSpan.FromMinutes(10) || cookie.AuthTimeUtc < requestedAt)
        {
            return null;
        }

        return requestedAt;
    }

    public static void IssueContinueConfirmation(
        HttpContext http,
        string clientId,
        string state,
        string sessionId,
        DateTimeOffset nowUtc)
    {
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(ContinuePurpose);
        var payload = string.Join(
            '|',
            clientId,
            HashState(state),
            sessionId,
            nowUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
        http.Response.Cookies.Append(
            ContinueCookieName,
            protector.Protect(payload),
            BuildCookieOptions(http));
    }

    public static bool ConsumeContinueConfirmation(
        HttpContext http,
        string clientId,
        string state,
        AuthenticatedCookieState? cookie,
        DateTimeOffset nowUtc)
    {
        if (!http.Request.Cookies.TryGetValue(ContinueCookieName, out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        DeleteCookie(http, ContinueCookieName);
        if (cookie is null || !TryUnprotect(http, ContinuePurpose, raw, out var unprotected))
        {
            return false;
        }

        var parts = unprotected.Split('|');
        if (parts.Length != 4
            || !string.Equals(parts[0], clientId, StringComparison.Ordinal)
            || !string.Equals(parts[1], HashState(state), StringComparison.Ordinal)
            || !string.Equals(parts[2], cookie.SessionId, StringComparison.Ordinal)
            || !long.TryParse(parts[3], CultureInfo.InvariantCulture, out var issuedSeconds))
        {
            return false;
        }

        return (nowUtc - DateTimeOffset.FromUnixTimeSeconds(issuedSeconds)) <= TimeSpan.FromMinutes(10);
    }

    internal static bool Guided(Dictionary<string, Microsoft.Extensions.Primitives.StringValues> query) =>
        query.TryGetValue("require_mfa", out var guided) && guided == "true"
        && query.TryGetValue("acr_values", out var acr) && acr.ToString().Split(' ').Contains("mfa", StringComparer.Ordinal);

    // Manual cancellation bypasses OpenIddict's ApplyAuthorizationResponse handler.
    // Pin the same issuer so clients validate cancellation just like any other response.
    internal static string PinnedIssuer(HttpContext http) =>
        http.RequestServices.GetRequiredService<IOptions<IdentityPlatformOptions>>().Value.IssuerUri.TrimEnd('/');

    public static string? BuildSafeCancelRedirectUrl(
        ClientRegistration client,
        string? redirectUri,
        string? state,
        string issuer,
        string oauthError = "access_denied")
    {
        ArgumentNullException.ThrowIfNull(client);
        if (string.IsNullOrWhiteSpace(redirectUri) || !client.HasRedirectUri(redirectUri))
        {
            return null;
        }

        var query = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["error"] = oauthError,
        };
        if (!string.IsNullOrWhiteSpace(state))
        {
            query["state"] = state;
        }

        query["iss"] = issuer;
        return QueryHelpers.AddQueryString(redirectUri, query);
    }

    public static async Task<string?> ResolveTrustedClientNamesAsync(
        IClientRegistryReader registry,
        string? rawClientIds,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(registry);
        if (string.IsNullOrWhiteSpace(rawClientIds))
        {
            return null;
        }

        var matched = new List<string>();
        foreach (var part in rawClientIds
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Take(10))
        {
            var client = await registry.FindByClientIdAsync(part, cancellationToken);
            if (client is not null && !matched.Contains(client.DisplayName, StringComparer.Ordinal))
            {
                matched.Add(client.DisplayName);
            }
        }

        return matched.Count == 0 ? null : string.Join(", ", matched);
    }

    private static CookieOptions BuildCookieOptions(HttpContext http) =>
        new()
        {
            HttpOnly = true,
            Secure = http.Request.IsHttps,
            SameSite = SameSiteMode.Lax,
            Path = "/connect/authorize",
            MaxAge = TimeSpan.FromMinutes(10),
            IsEssential = true,
        };

    private static void DeleteCookie(HttpContext http, string name) =>
        http.Response.Cookies.Delete(
            name,
            new CookieOptions
            {
                HttpOnly = true,
                Secure = http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/connect/authorize",
            });

    private static bool TryUnprotect(HttpContext http, string purpose, string raw, out string value)
    {
        try
        {
            var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(purpose);
            value = protector.Unprotect(raw);
            return true;
        }
        catch (CryptographicException)
        {
            value = string.Empty;
            return false;
        }
    }

    private static string HashState(string state) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(state ?? string.Empty)));
}
