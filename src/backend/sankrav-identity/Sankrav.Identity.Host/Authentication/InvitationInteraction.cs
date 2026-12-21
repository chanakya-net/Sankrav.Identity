using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace Sankrav.Identity.Host.Authentication;

// The interaction is scoped to this browser's antiforgery cookie, never to an account supplied by a caller.
// A new form correlation is minted when switching from account selection to restricted MFA setup.
internal sealed record InvitationInteraction(
    string Ticket,
    DateTimeOffset Until,
    Guid? Actor = null,
    long Revision = 0,
    string? Key = null,
    string? Session = null)
{
    private const string Name = "__Host-sankrav-invitation";
    public bool PreferLogin { get; init; }
    public Guid Correlation { get; init; } = Guid.NewGuid();
    public override string ToString() => nameof(InvitationInteraction);

    private static IDataProtector? Protector(HttpContext http)
    {
        var name = http.RequestServices.GetRequiredService<IOptions<AntiforgeryOptions>>().Value.Cookie.Name;
        if (name == null || http.Request.Cookies[name] is not { Length: > 0 and <= 4096 } token)
        {
            return null;
        }
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
        return http.RequestServices.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("Sankrav.Identity.Invitation.v1", digest);
    }

    internal static InvitationInteraction? Read(HttpContext http, DateTimeOffset now)
    {
        if (http.Request.Cookies[Name] is not { Length: > 0 and < 4096 } value || Protector(http) is not { } protector)
        {
            return null;
        }
        try
        {
            var state = JsonSerializer.Deserialize<InvitationInteraction>(protector.Unprotect(value));
            return state?.Until > now ? state : null;
        }
        catch (Exception ex) when (ex is JsonException or CryptographicException)
        {
            return null;
        }
    }

    internal void Save(HttpContext http)
    {
        var protector = Protector(http) ?? throw new InvalidOperationException("A validated browser interaction is required.");
        if (http.Request.Cookies.ContainsKey(RecoveryCookie))
        {
            http.Response.Cookies.Delete(RecoveryCookie, Options());
        }
        http.Response.Cookies.Append(Name, protector.Protect(JsonSerializer.Serialize(this)), Options());
    }

    internal static void Clear(HttpContext http)
    {
        http.Response.Cookies.Delete(Name, Options());
        http.Response.Cookies.Delete(RecoveryCookie, Options());
    }

    // Opening a reset email can rotate the Strict antiforgery cookie. Only the exact completed reset
    // challenge can restore a sign-in-only invitation interaction in this browser.
    private const string RecoveryCookie = "__Host-sankrav-invitation-reset";
    private const string Purpose = "Sankrav.Identity.InvitationReset.v1";

    internal void RememberReset(HttpContext http, Guid challenge)
    {
        var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(Purpose, challenge.ToString("D"));
        var value = protector.Protect(JsonSerializer.Serialize(this));
        http.Response.Cookies.Append(RecoveryCookie, value, Options());
    }

    internal static bool ResumeAfterReset(HttpContext http, Guid challenge, DateTimeOffset now)
    {
        if (http.Request.Cookies[RecoveryCookie] is not { Length: > 0 and < 4096 } value)
        {
            return false;
        }
        try
        {
            var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector(Purpose, challenge.ToString("D"));
            var state = JsonSerializer.Deserialize<InvitationInteraction>(protector.Unprotect(value));
            if (state == null || state.Until <= now || state.Key != null)
            {
                return false;
            }
            var current = Read(http, now);
            if (current != null && current.Correlation != state.Correlation)
            {
                return false;
            }
            (state with { Correlation = Guid.NewGuid(), PreferLogin = true }).Save(http);
            return true;
        }
        catch (Exception ex) when (ex is JsonException or CryptographicException)
        {
            return false;
        }
    }

    private static CookieOptions Options() => new()
    {
        Path = "/",
        Secure = true,
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        IsEssential = true,
    };
}
