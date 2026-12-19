using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Mvc;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Middleware;
using Sankrav.Identity.Host.Serialization;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Serialization;

namespace Sankrav.Identity.Host.Extensions;

public static class IdentityHostExtensions
{
    public const string DefaultDenyCorsPolicy = IdentitySecurityExtensions.DefaultDenyCorsPolicy;

    public static IServiceCollection AddIdentityPlatformCore(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        var platformOptions = new IdentityPlatformOptions();
        configuration.GetSection(IdentityPlatformOptions.SectionName).Bind(platformOptions);
        var issuerResult = IssuerUri.Create(platformOptions.IssuerUri);
        if (issuerResult.IsError)
        {
            throw new InvalidOperationException(issuerResult.FirstError.Description);
        }

        var oidcOptions = new OidcServerOptions();
        configuration.GetSection(OidcServerOptions.SectionName).Bind(oidcOptions);

        services.AddIdentityBrowserSecurity();
        services.AddIdentityAccountsAndOidc(issuerResult.Value.Value, environment, oidcOptions);
        AddHostWebServices(services);
        return services;
    }

    private static void AddHostWebServices(IServiceCollection services)
    {
        services.AddSingleton<InternalServiceCredentialCache>();
        services.AddSingleton<CachedDiscoveryDocumentService>();
        services.AddScoped<AntiforgeryValidationFilter>();
        services.AddHostedService<KeyRingWarmupHostedService>();

        services.AddOpenTelemetry()
            .WithTracing(tracing => tracing.AddAspNetCoreInstrumentation(o => o.RecordException = false))
            .WithMetrics(metrics => metrics.AddAspNetCoreInstrumentation());

        services.AddRazorPages();
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddConcurrencyLimiter("account-pages", limiter =>
            {
                limiter.PermitLimit = 64;
                limiter.QueueLimit = 0;
            });
        });

        services.AddControllers(options =>
            {
                // Enforce CSRF protection on all browser/cookie-authenticated mutations by default.
                options.Filters.AddService<AntiforgeryValidationFilter>();
            })
            .AddJsonOptions(opts =>
            {
                opts.JsonSerializerOptions.TypeInfoResolverChain.Insert(0, HostJsonContext.Default);
                opts.JsonSerializerOptions.TypeInfoResolverChain.Insert(1, IdentityJsonContext.Default);
            });
    }
}
