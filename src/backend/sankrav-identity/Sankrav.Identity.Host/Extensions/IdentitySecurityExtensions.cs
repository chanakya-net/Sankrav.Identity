namespace Sankrav.Identity.Host.Extensions;

public static class IdentitySecurityExtensions
{
    public const string DefaultDenyCorsPolicy = "DefaultDeny";

    public static IServiceCollection AddIdentityBrowserSecurity(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddAntiforgery(options =>
        {
            options.Cookie.Name = "__Host-sankrav-csrf";
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.Path = "/";
            options.Cookie.Domain = null;
        });

        services.Configure<CookiePolicyOptions>(options =>
        {
            options.HttpOnly = Microsoft.AspNetCore.CookiePolicy.HttpOnlyPolicy.Always;
            options.Secure = CookieSecurePolicy.Always;
            options.MinimumSameSitePolicy = SameSiteMode.Lax;
            options.OnAppendCookie = cookieContext =>
            {
                // Host-only cookies only: never scope provider cookies to a parent domain.
                cookieContext.CookieOptions.Domain = null;
            };
        });

        services.AddCors(options =>
        {
            options.AddPolicy(DefaultDenyCorsPolicy, policy =>
            {
                policy.DisallowCredentials();
            });
        });

        return services;
    }
}
