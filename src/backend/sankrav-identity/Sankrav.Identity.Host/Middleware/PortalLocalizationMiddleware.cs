using System.Globalization;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Middleware;

internal sealed class PortalLocalizationMiddleware(RequestDelegate next, IPortalLocalizer localizer)
{
    public const string LocaleItemKey = "Sankrav.Identity.PortalLocale";
    public const string LocaleCookieName = "__Host-sankrav-lang";

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Request.Path.StartsWithSegments("/Account", StringComparison.OrdinalIgnoreCase))
        {
            var queryHint = context.Request.Query["lang"].FirstOrDefault()
                ?? context.Request.Query["ui_locales"].FirstOrDefault();
            var cookieHint = context.Request.Cookies.TryGetValue(LocaleCookieName, out var savedLang)
                ? savedLang
                : null;
            var validated = context.Items.TryGetValue(AccountCookie.ValidatedStateKey, out var raw)
                ? raw as AuthenticatedCookieState
                : null;
            var acceptLang = context.Request.Headers.AcceptLanguage.ToString();

            var negotiated = localizer.Negotiate(
                !string.IsNullOrWhiteSpace(queryHint) ? queryHint : cookieHint,
                validated?.AccountLanguage,
                acceptLang);

            if (!string.IsNullOrWhiteSpace(queryHint)
                && localizer.IsSupported(queryHint)
                && !string.Equals(context.Request.Query["shared"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase))
            {
                context.Response.Cookies.Append(
                    LocaleCookieName,
                    negotiated,
                    new CookieOptions
                    {
                        HttpOnly = true,
                        Secure = context.Request.IsHttps,
                        SameSite = SameSiteMode.Lax,
                        Path = "/",
                        MaxAge = TimeSpan.FromDays(90),
                        IsEssential = true,
                    });
            }

            context.Items[LocaleItemKey] = negotiated;
            try
            {
                var culture = CultureInfo.GetCultureInfo(negotiated);
                CultureInfo.CurrentUICulture = culture;
                CultureInfo.CurrentCulture = culture;
            }
            catch (CultureNotFoundException)
            {
                // Fall back to process culture if OS lacks ICU data for a custom tag.
            }
        }

        return next(context);
    }
}
