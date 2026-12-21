using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;

namespace Sankrav.Identity.Host.Authentication;

internal sealed record PendingMfaSignIn(
    Guid AccountId,
    long Revision,
    string FirstFactorMethod,
    string SessionMode,
    string? ReturnUrl,
    DateTimeOffset ExpiresAtUtc);

internal sealed record PendingMfaEnroll(
    Guid AccountId,
    string SessionId,
    string SharedKeyBase32,
    DateTimeOffset ExpiresAtUtc);

internal sealed record StepUpTarget(
    string ReturnPath,
    string FocusElementId,
    DateTimeOffset ExpiresAtUtc,
    bool RequiresMfa = false);

internal sealed record PendingResendState(
    string Purpose,
    string Destination,
    string? MaskedDestination,
    string SessionMode,
    DateTimeOffset ExpiresAtUtc,
    string? RegName = null,
    string? RegLanguage = null);

internal static class PortalProtectedTokens
{
    public const string MfaChallengeCookieName = "__Host-sankrav-mfa";
    public const string ResendCookieName = "__Host-sankrav-resend";
    public const int MaxReturnTokenLength = 1024;

    private const string MfaSignInPurpose = "Sankrav.Identity.Portal.MfaSignIn.v1";
    private const string MfaEnrollPurpose = "Sankrav.Identity.Portal.MfaEnroll.v1";
    private const string StepUpPurpose = "Sankrav.Identity.Portal.StepUp.v1";
    private const string ResendPurpose = "Sankrav.Identity.Portal.Resend.v1";

    private const string RegistrationPrefix = "__Host-sankrav-registration-";
    private const string RegistrationPurpose = "Sankrav.Identity.Portal.Registration.v2:";

    internal sealed record RegistrationState(long Issued, string Continuation, string Binding, string? Masked)
    {
        public override string ToString() => nameof(RegistrationState);
    }

    public static void SetRegistration(HttpContext http, Guid id, string resume, string binding, int seconds, string? masked)
    {
        var now = http.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
        // Browsers need not send cookies oldest first. Only trust the protected issuance time.
        var prior = RegistrationCookies(http)
            .OrderByDescending(name => ReadRegistration(http, name, now)?.Issued ?? 0)
            .ThenBy(name => name, StringComparer.Ordinal);
        foreach (var old in prior.Skip(3))
        {
            http.Response.Cookies.Delete(old, RegistrationOptions());
        }

        var cookie = RegistrationOptions();
        cookie.MaxAge = TimeSpan.FromSeconds(seconds);
        var name = RegistrationPrefix + id.ToString("N");
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(RegistrationPurpose + name);
        var payload = string.Join('\n',
            now.UtcTicks.ToString(CultureInfo.InvariantCulture),
            now.AddSeconds(seconds).UtcTicks.ToString(CultureInfo.InvariantCulture),
            ResumeHash(resume),
            binding,
            masked ?? "");
        http.Response.Cookies.Append(name, protector.Protect(payload), cookie);
    }

    private static CookieOptions RegistrationOptions() =>
        new()
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = "/",
            IsEssential = true,
        };

    private static string ResumeHash(string resume) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(resume)));

    internal static RegistrationState? Registration(HttpContext http, Guid id, string resume, DateTimeOffset now)
    {
        var registration = ReadRegistration(http, RegistrationPrefix + id.ToString("N"), now);
        return registration?.Continuation == ResumeHash(resume) ? registration : null;
    }

    private static RegistrationState? ReadRegistration(HttpContext http, string name, DateTimeOffset now)
    {
        if (http.Request.Cookies[name] is not { Length: > 0 and <= 1536 } raw
            || !TryUnprotect(http, RegistrationPurpose + name, raw, out var payload))
        {
            return null;
        }

        var fields = payload.Split('\n', 5);
        if (fields.Length != 5 || !long.TryParse(fields[0], CultureInfo.InvariantCulture, out var issued)
            || !long.TryParse(fields[1], CultureInfo.InvariantCulture, out var until) || until <= now.UtcTicks)
        {
            return null;
        }
        return new RegistrationState(issued, fields[2], fields[3], fields[4].Length == 0 ? null : fields[4]);
    }

    private static IEnumerable<string> RegistrationCookies(HttpContext http) =>
        http.Request.Cookies.Keys.Where(name => name.StartsWith(RegistrationPrefix, StringComparison.Ordinal)
            && Guid.TryParseExact(name.AsSpan(RegistrationPrefix.Length), "N", out _));

    public static void ClearSignInState(HttpContext http)
    {
        ClearResendState(http);
        ClearPendingMfaSignIn(http);
        foreach (var name in RegistrationCookies(http))
        {
            http.Response.Cookies.Delete(name, RegistrationOptions());
        }
    }

    public static void ClearRegistration(HttpContext http, Guid id) =>
        http.Response.Cookies.Delete(RegistrationPrefix + id.ToString("N"), RegistrationOptions());

    public static void SetPendingMfaSignIn(HttpContext http, PendingMfaSignIn pending)
    {
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(MfaSignInPurpose);
        var payload = string.Join(
            '\n',
            pending.AccountId.ToString("D"),
            pending.Revision.ToString(CultureInfo.InvariantCulture),
            pending.FirstFactorMethod,
            pending.SessionMode,
            pending.ExpiresAtUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            pending.ReturnUrl ?? string.Empty);
        http.Response.Cookies.Append(
            MfaChallengeCookieName,
            protector.Protect(payload),
            new CookieOptions
            {
                HttpOnly = true,
                Secure = http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/",
                MaxAge = TimeSpan.FromMinutes(10),
                IsEssential = true,
            });
    }

    public static PendingMfaSignIn? ReadPendingMfaSignIn(HttpContext http, DateTimeOffset nowUtc)
    {
        if (!http.Request.Cookies.TryGetValue(MfaChallengeCookieName, out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (!TryUnprotect(http, MfaSignInPurpose, raw, out var payload))
        {
            return null;
        }

        var parts = payload.Split('\n', 6);
        if (parts.Length < 5
            || !Guid.TryParse(parts[0], out var actor)
            || !long.TryParse(parts[1], CultureInfo.InvariantCulture, out var rev)
            || !long.TryParse(parts[4], CultureInfo.InvariantCulture, out var expUnix))
        {
            return null;
        }

        var expires = DateTimeOffset.FromUnixTimeSeconds(expUnix);
        if (expires <= nowUtc)
        {
            return null;
        }

        var returnUrl = parts.Length == 6 && !string.IsNullOrEmpty(parts[5]) ? parts[5] : null;
        return new PendingMfaSignIn(actor, rev, parts[2], parts[3], returnUrl, expires);
    }

    public static void ClearPendingMfaSignIn(HttpContext http) =>
        http.Response.Cookies.Delete(
            MfaChallengeCookieName,
            new CookieOptions
            {
                HttpOnly = true,
                Secure = http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/",
            });

    public static string ProtectEnrollmentState(HttpContext http, PendingMfaEnroll enroll, string? resume = null)
    {
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(EnrollmentPurpose(resume));
        var payload = string.Join(
            '|',
            enroll.AccountId.ToString("D"),
            enroll.SessionId,
            enroll.SharedKeyBase32,
            enroll.ExpiresAtUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
        return protector.Protect(payload);
    }

    private static string EnrollmentPurpose(string? resume) =>
        resume == null ? MfaEnrollPurpose : MfaEnrollPurpose + ":" + resume;

    public static PendingMfaEnroll? UnprotectEnrollmentState(
        HttpContext http, string? raw, DateTimeOffset nowUtc, string? resume = null)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > MaxReturnTokenLength)
        {
            return null;
        }

        if (!TryUnprotect(http, EnrollmentPurpose(resume), raw, out var payload))
        {
            return null;
        }

        var parts = payload.Split('|');
        if (parts.Length != 4
            || !Guid.TryParse(parts[0], out var actor)
            || !long.TryParse(parts[3], CultureInfo.InvariantCulture, out var expUnix))
        {
            return null;
        }

        var expires = DateTimeOffset.FromUnixTimeSeconds(expUnix);
        return expires <= nowUtc ? null : new PendingMfaEnroll(actor, parts[1], parts[2], expires);
    }

    public static string ProtectStepUpTarget(
        HttpContext http,
        string returnPath,
        string focusElementId,
        DateTimeOffset nowUtc,
        bool requiresMfa = false)
    {
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(StepUpPurpose);
        var safePath = returnPath.Length <= 256 ? returnPath : "/Account/Security";
        var safeFocus = focusElementId.Length <= 64 ? focusElementId : string.Empty;
        var payload = string.Join(
            '\n',
            safePath,
            safeFocus,
            nowUtc.AddMinutes(10).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            requiresMfa ? "1" : "0");
        return protector.Protect(payload);
    }

    public static StepUpTarget? UnprotectStepUpTarget(HttpContext http, string? raw, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > MaxReturnTokenLength)
        {
            return null;
        }

        if (!TryUnprotect(http, StepUpPurpose, raw, out var payload))
        {
            return null;
        }

        var parts = payload.Split('\n', 4);
        if (parts.Length < 3
            || !long.TryParse(parts[2], CultureInfo.InvariantCulture, out var expUnix))
        {
            return null;
        }

        var expires = DateTimeOffset.FromUnixTimeSeconds(expUnix);
        var reqMfa = parts.Length == 4 && parts[3] == "1";
        return expires <= nowUtc ? null : new StepUpTarget(parts[0], parts[1], expires, reqMfa);
    }

    public static void SetResendState(HttpContext http, PendingResendState state)
    {
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(ResendPurpose);
        var payload = string.Join(
            '\n',
            state.Purpose,
            state.Destination,
            state.MaskedDestination ?? string.Empty,
            state.SessionMode,
            state.ExpiresAtUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            state.RegName ?? string.Empty,
            state.RegLanguage ?? string.Empty);
        http.Response.Cookies.Append(
            ResendCookieName,
            protector.Protect(payload),
            new CookieOptions
            {
                HttpOnly = true,
                Secure = http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/",
                MaxAge = TimeSpan.FromMinutes(15),
                IsEssential = true,
            });
    }

    public static PendingResendState? ReadResendState(HttpContext http, DateTimeOffset nowUtc)
    {
        if (!http.Request.Cookies.TryGetValue(ResendCookieName, out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (!TryUnprotect(http, ResendPurpose, raw, out var payload))
        {
            return null;
        }

        var parts = payload.Split('\n', 7);
        if (parts.Length < 5 || !long.TryParse(parts[4], CultureInfo.InvariantCulture, out var expUnix))
        {
            return null;
        }

        var expires = DateTimeOffset.FromUnixTimeSeconds(expUnix);
        if (expires <= nowUtc)
        {
            return null;
        }

        var regName = parts.Length >= 6 && !string.IsNullOrEmpty(parts[5]) ? parts[5] : null;
        var regLang = parts.Length >= 7 && !string.IsNullOrEmpty(parts[6]) ? parts[6] : null;
        return new PendingResendState(
            parts[0],
            parts[1],
            string.IsNullOrEmpty(parts[2]) ? null : parts[2],
            parts[3],
            expires,
            regName,
            regLang);
    }

    public static void ClearResendState(HttpContext http) =>
        http.Response.Cookies.Delete(
            ResendCookieName,
            new CookieOptions
            {
                HttpOnly = true,
                Secure = http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/",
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
}
