using System.Text.Json;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Mvc;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Middleware;
using Sankrav.Identity.Host.Serialization;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Observability;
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

        var eventsOptions = new SessionsEventsOptions();
        configuration.GetSection(SessionsEventsOptions.SectionName).Bind(eventsOptions);

        services.AddIdentityBrowserSecurity();
        services.AddOptions<CredentialRefreshOptions>()
            .Bind(configuration.GetSection("CredentialRefresh"))
            .Validate(options => options.IsValid, "Invalid credential refresh schedule.")
            .ValidateOnStart();
        services.AddIdentityAccountsAndOidc(issuerResult.Value.Value, environment, oidcOptions);
        AddHostWebServices(services, eventsOptions);
        return services;
    }

    private static void AddHostWebServices(IServiceCollection services, SessionsEventsOptions eventsOptions)
    {
        services.AddSingleton<InternalServiceCredentialCache>();
        services.AddSingleton<Infrastructure.Oidc.IRegistryCredentialCache>(sp => sp.GetRequiredService<InternalServiceCredentialCache>());
        services.AddSingleton<CachedDiscoveryDocumentService>();
        services.AddSingleton<EventJwksCache>();
        services.AddScoped<AntiforgeryValidationFilter>();
        services.AddScoped<Oidc.LogoutFlow>();
        services.AddSingleton<SignalAdmissionFilter>();
        services.AddHostedService<KeyRingWarmupHostedService>();
        services.AddHostedService<SessionExpirySweeperService>();
        services.AddHostedService<ApplicationTestRunner>();

        services.AddOpenTelemetry()
            .WithTracing(tracing => tracing.AddAspNetCoreInstrumentation(o => o.RecordException = false))
            .WithMetrics(metrics => metrics.AddAspNetCoreInstrumentation());

        services.AddRazorPages();
        AddHostRateLimiters(services, eventsOptions);

        services.AddControllers(options =>
            {
                // Enforce CSRF protection on all browser/cookie-authenticated mutations by default.
                options.Filters.AddService<AntiforgeryValidationFilter>();
            })
            .AddJsonOptions(opts =>
            {
                opts.JsonSerializerOptions.TypeInfoResolverChain.Insert(0, HostJsonContext.Default);
                opts.JsonSerializerOptions.TypeInfoResolverChain.Insert(1, IdentityJsonContext.Default);
                opts.JsonSerializerOptions.TypeInfoResolverChain.Insert(2, ContractJson.Default);
            });
    }

    private static void AddHostRateLimiters(IServiceCollection services, SessionsEventsOptions eventsOptions)
    {
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = HandleRateLimitRejectedAsync;
            options.AddConcurrencyLimiter("product-signals", limiter =>
            {
                limiter.PermitLimit = 16;
                limiter.QueueLimit = 0;
            });
            options.AddConcurrencyLimiter("account-pages", limiter =>
            {
                limiter.PermitLimit = 64;
                limiter.QueueLimit = 0;
            });
            options.AddConcurrencyLimiter("status-api", limiter =>
            {
                limiter.PermitLimit = Math.Max(1, eventsOptions.StatusMaxConcurrency);
                limiter.QueueLimit = Math.Max(0, eventsOptions.StatusQueueLimit);
            });
        });
    }

    private static async ValueTask HandleRateLimitRejectedAsync(
        OnRejectedContext ctx,
        CancellationToken ct)
    {
        if (ctx.HttpContext.Request.Path.StartsWithSegments("/api/v1/signals")
            || ctx.HttpContext.Request.Path.StartsWithSegments("/api/v2/review-responses"))
        {
            var problem = SignalAdmissionFilter.Rejected(ctx.HttpContext);
            ctx.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            ctx.HttpContext.Response.ContentType = problem.ContentType;
            await ctx.HttpContext.Response.WriteAsync(problem.Content!, ct);
            return;
        }

        if (ctx.HttpContext.Request.Path.StartsWithSegments("/api/v1/status", StringComparison.OrdinalIgnoreCase))
        {
            IdentityTelemetry.StatusShedCounter.Add(1);
            ctx.HttpContext.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            ctx.HttpContext.Response.Headers.RetryAfter = "1";
            ctx.HttpContext.Response.ContentType = "application/json; charset=utf-8";
            await JsonSerializer.SerializeAsync(
                ctx.HttpContext.Response.Body,
                new Problem("unavailable", ctx.HttpContext.TraceIdentifier),
                ContractJson.Default.Problem,
                ct);
            return;
        }

        ctx.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
    }
}
