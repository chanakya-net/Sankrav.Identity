using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace Sankrav.Identity.Infrastructure.Middleware;

public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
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
        headers[HeaderNames.ContentSecurityPolicy] = context.Request.Path.StartsWithSegments("/Account")
            ? ContentSecurityPolicyValue + "; script-src 'self'; style-src 'self'"
            : ContentSecurityPolicyValue;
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
            headers[HeaderNames.CacheControl] = DiscoveryCacheControlValue;
        }
        else
        {
            headers[HeaderNames.CacheControl] = SensitiveCacheControlValue;
            headers[HeaderNames.Pragma] = "no-cache";
        }
    }

    private static bool IsCacheableMetadataPath(PathString path) =>
        path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase);
}
