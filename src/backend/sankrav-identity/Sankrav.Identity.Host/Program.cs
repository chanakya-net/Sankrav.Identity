using Sankrav.Identity.Infrastructure.Middleware;
using Sankrav.Identity.Infrastructure.Accounts;
using System.Net;
using JasperFx;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Endpoints;
using Sankrav.Identity.Host.Extensions;
using Sankrav.Identity.Host.Middleware;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure;
using Sankrav.Identity.Infrastructure.Messaging;

namespace Sankrav.Identity.Host;

public sealed class Program
{
    private const string RehearsalCanaryPurpose = "Sankrav.Identity.RestoreRehearsal.Canary";

    public static async Task<int> Main(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        await using var app = BuildApplication(args);
        if (args.Length > 0 && string.Equals(args[0], "codegen", StringComparison.OrdinalIgnoreCase))
        {
            return await app.RunJasperFxCommands(args);
        }

        if (args.Length >= 3 && string.Equals(args[0], "verify-keyring", StringComparison.OrdinalIgnoreCase))
        {
            return RunKeyRingCanaryCommand(app.Services, args[1], args[2]);
        }

        await app.RunAsync();
        return 0;
    }

    public static int RunKeyRingCanaryCommand(IServiceProvider services, string mode, string payload)
    {
        ArgumentNullException.ThrowIfNull(services);
        var protector = services.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(RehearsalCanaryPurpose);
        if (string.Equals(mode, "protect", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine(protector.Protect(payload));
            return 0;
        }

        if (string.Equals(mode, "unprotect", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine(protector.Unprotect(payload));
            return 0;
        }

        Console.Error.WriteLine("Usage: verify-keyring <protect|unprotect> <payload>");
        return 2;
    }

    public static WebApplication BuildApplication(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        builder.AddIdentityLogging();
        builder.Services.AddApplication();
        builder.Services.AddInfrastructure(builder.Configuration, builder.Environment, DatabaseRoleKind.HostRuntime);
        builder.Services.AddIdentityPlatformCore(builder.Configuration, builder.Environment);
        builder.Services.AddSankravIdentityWolverine(
            typeof(Program).Assembly,
            builder.Environment,
            opts =>
            {
                opts.Discovery.IncludeAssembly(typeof(Sankrav.Identity.Application.DependencyInjection).Assembly);
            });

        var app = builder.Build();
        ConfigurePipeline(app);
        return app;
    }

    private static void ConfigurePipeline(WebApplication app)
    {
        app.UseMiddleware<CorrelationIdMiddleware>();
        app.UseMiddleware<SecurityHeadersMiddleware>();
        app.UseMiddleware<SafeExceptionHandlingMiddleware>();
        ConfigureTransportSecurity(app);
        app.UseCookiePolicy();

        // Health probes stay isolated from OpenIddict authentication middleware so /health/ready
        // cleanly reports 503 Platform.SigningKeyUnavailable when signing keys cannot be loaded.
        HealthEndpoints.UseHealthBranch(app);

        LimitAccountForms(app);
        app.UseStaticFiles();
        app.UseRouting();
        app.UseCors(IdentityHostExtensions.DefaultDenyCorsPolicy);
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseAntiforgery();

        // Cached discovery document from pinned issuer (0 database round trips per Stage 2 PM10).
        app.MapGet("/.well-known/openid-configuration", (CachedDiscoveryDocumentService discovery) =>
        {
            var bytes = discovery.GetDocumentBytes();
            return Results.Bytes(bytes, contentType: "application/json; charset=utf-8");
        });

        app.MapControllers();
        app.MapRazorPages().RequireRateLimiting("account-pages");
        _ = app.Services.GetRequiredService<PasswordPolicy>();
    }

    private static void LimitAccountForms(WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            if (context.Request.Path.StartsWithSegments("/Account"))
            {
                var size = context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>();
                if (size is { IsReadOnly: false })
                {
                    size.MaxRequestBodySize = 16384;
                }
            }

            await next();
        });
    }

    private static void ConfigureTransportSecurity(WebApplication app)
    {
        var platformOptions = app.Services.GetRequiredService<IOptions<IdentityPlatformOptions>>().Value;
        app.UseForwardedHeaders(BuildForwardedHeadersOptions(platformOptions.TrustedProxyCidrs));

        if (!platformOptions.ExposeInternalEndpoints)
        {
            app.Use(async (context, next) =>
            {
                if (context.Request.Path.StartsWithSegments("/internal"))
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    return;
                }

                await next();
            });
        }

        if (platformOptions.ExposeInternalEndpoints && app.Environment.IsEnvironment("Local"))
        {
            app.MapGet("/internal/diagnostics/allocated-bytes", () =>
                    GC.GetTotalAllocatedBytes(precise: true).ToString(System.Globalization.CultureInfo.InvariantCulture))
                .RequireAuthorization(Authentication.InternalServiceAuthenticationHandler.TestSinkPolicy);
        }

        if (app.Environment.IsProduction())
        {
            app.UseHsts();
            app.UseWhen(
                context => !context.Request.Path.StartsWithSegments("/health"),
                branch => branch.UseHttpsRedirection());
        }
    }

    private static ForwardedHeadersOptions BuildForwardedHeadersOptions(IReadOnlyList<string> trustedCidrs)
    {
        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
            ForwardLimit = 2,
        };
        foreach (var cidr in trustedCidrs)
        {
            if (System.Net.IPNetwork.TryParse(cidr, out var network))
            {
                options.KnownIPNetworks.Add(network);
            }
        }

        return options;
    }
}
