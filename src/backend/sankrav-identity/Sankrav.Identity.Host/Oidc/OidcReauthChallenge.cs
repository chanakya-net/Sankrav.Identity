using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Sankrav.Identity.Application.Oidc;

namespace Sankrav.Identity.Host.Oidc;

internal static class OidcReauthChallenge
{
    private const string CookieName = "Sankrav.Oidc.Reauth";
    private const string Purpose = "Sankrav.Identity.Oidc.ReauthChallenge.v1";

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
            nowUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
        var protectedValue = protector.Protect(payload);
        http.Response.Cookies.Append(
            CookieName,
            protectedValue,
            new CookieOptions
            {
                HttpOnly = true,
                Secure = http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/connect/authorize",
                MaxAge = TimeSpan.FromMinutes(10),
                IsEssential = true,
            });
    }

    public static DateTimeOffset? ConsumeIfFreshReauth(
        HttpContext http,
        string clientId,
        string state,
        AuthenticatedCookieState? cookie)
    {
        if (!http.Request.Cookies.TryGetValue(CookieName, out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        // Always clear the single-use challenge cookie on return.
        http.Response.Cookies.Delete(
            CookieName,
            new CookieOptions
            {
                HttpOnly = true,
                Secure = http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/connect/authorize",
            });

        if (cookie is null)
        {
            return null;
        }

        string unprotected;
        try
        {
            var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose);
            unprotected = protector.Unprotect(raw);
        }
        catch (CryptographicException)
        {
            return null;
        }

        var parts = unprotected.Split('|');
        if (parts.Length != 4
            || !string.Equals(parts[0], clientId, StringComparison.Ordinal)
            || !string.Equals(parts[1], HashState(state), StringComparison.Ordinal)
            || string.Equals(parts[2], cookie.SessionId, StringComparison.Ordinal)
            || !long.TryParse(parts[3], CultureInfo.InvariantCulture, out var requestedSeconds))
        {
            return null;
        }

        return DateTimeOffset.FromUnixTimeSeconds(requestedSeconds);
    }

    private static string HashState(string state) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(state ?? string.Empty)));
}
