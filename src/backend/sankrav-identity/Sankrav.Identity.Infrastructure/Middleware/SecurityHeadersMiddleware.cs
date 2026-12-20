using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace Sankrav.Identity.Infrastructure.Middleware;

public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    public const string OidcFormActionOriginItemKey = "Sankrav.Identity.OidcFormActionOrigin";
    public const string MetadataCacheControlItemKey = "Sankrav.Identity.MetadataCacheControl";

    public const string ContentSecurityPolicyValue =
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

    public const string PermissionsPolicyValue = "camera=(), microphone=(), geolocation=(), payment=()";
    public const string ReferrerPolicyValue = "no-referrer";
    public const string FrameOptionsValue = "DENY";
    public const string ContentTypeOptionsValue = "nosniff";
    public const string SensitiveCacheControlValue = "no-store, no-cache, max-age=0";
    public const string DiscoveryCacheControlValue = "public, max-age=300";
    public const string StrictTransportSecurityValue = "max-age=31536000; includeSubDomains";

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        ApplyHeaders(context);
        context.Response.OnStarting(static state =>
        {
            ApplyHeaders((HttpContext)state);
            return Task.CompletedTask;
        }, context);
        return next(context);
    }

    public static void ApplyHeaders(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var headers = context.Response.Headers;
        headers[HeaderNames.ContentSecurityPolicy] = BuildCsp(context);
        headers[HeaderNames.XFrameOptions] = FrameOptionsValue;
        headers[HeaderNames.XContentTypeOptions] = ContentTypeOptionsValue;
        headers["Referrer-Policy"] = ReferrerPolicyValue;
        headers["Permissions-Policy"] = PermissionsPolicyValue;

        if (context.Request.IsHttps)
        {
            headers[HeaderNames.StrictTransportSecurity] = StrictTransportSecurityValue;
        }

        if (context.Response.StatusCode == 200 && IsCacheableMetadataPath(context.Request.Path))
        {
            var customCache = context.Items.Count > 0
                && context.Items.TryGetValue(MetadataCacheControlItemKey, out var ccObj)
                && ccObj is string cc && !string.IsNullOrEmpty(cc)
                ? cc
                : DiscoveryCacheControlValue;
            headers[HeaderNames.CacheControl] = customCache;
        }
        else
        {
            headers[HeaderNames.CacheControl] = SensitiveCacheControlValue;
            headers[HeaderNames.Pragma] = "no-cache";
        }
    }

    private static string BuildCsp(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments("/Account"))
        {
            return ContentSecurityPolicyValue;
        }

        if (context.Items.Count > 0
            && context.Items.TryGetValue(OidcFormActionOriginItemKey, out var originObj)
            && originObj is string origin
            && !string.IsNullOrEmpty(origin))
        {
            return string.Concat(
                ContentSecurityPolicyValue,
                " ",
                origin,
                "; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'");
        }

        return ContentSecurityPolicyValue + "; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'";
    }

    private static bool IsCacheableMetadataPath(PathString path) =>
        path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase);
}
