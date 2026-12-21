using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.RateLimiting;
using Npgsql;

namespace Sankrav.Identity.Admin;

public sealed class AdminProgram
{
    public static async Task Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 16_384);
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        RegisterServices(builder);
        ConfigureBrowser(builder);
        var app = builder.Build();
        _ = app.Services.GetRequiredService<OperatorDirectory>();
        AdminRoutes.Map(app);
        await app.RunAsync();
    }

    private static void RegisterServices(WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(
            builder.Configuration.GetConnectionString("IdentityDb") ?? throw new InvalidOperationException("Missing Admin DB.")));
        builder.Services.AddKeyedSingleton("operator-auth", (_, _) => NpgsqlDataSource.Create(
            builder.Configuration.GetConnectionString("OperatorAuthenticationDb")
                ?? throw new InvalidOperationException("Missing operator authentication DB.")));
        foreach (var (key, name) in new[] { ("enrollment", "OperatorEnrollmentDb"), ("case-custody", "CaseCustodyDb") })
        {
            if (builder.Configuration.GetConnectionString(name) is { Length: > 0 } connection)
            {
                builder.Services.AddKeyedSingleton(key, (_, _) => NpgsqlDataSource.Create(connection));
            }
        }
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddScoped<OperatorContext>();
        builder.Services.AddScoped<SetupQueries>();
        builder.Services.AddScoped<ServerDirectory>();
        builder.Services.AddScoped<ApplicationSetups>();
        builder.Services.AddSingleton<OperatorDirectory>();
        builder.Services.AddScoped<OperatorSessions>();
        builder.Services.AddScoped<AccountDirectory>();
        builder.Services.AddScoped<CustomerSessions>();
        builder.Services.AddScoped<AccountCommands>();
        builder.Services.Configure<Sankrav.Identity.Application.Events.SessionsEventsOptions>(
            builder.Configuration.GetSection("SessionsEvents"));
    }

    private static void ConfigureDataProtection(WebApplicationBuilder builder)
    {
        var protection = builder.Services.AddDataProtection().SetApplicationName("Sankrav.Identity.Admin");
        if (builder.Environment.IsEnvironment("Local"))
        {
            protection.PersistKeysToFileSystem(new DirectoryInfo("/operator-keys"));
            return;
        }
        if (builder.Environment.IsDevelopment() || builder.Environment.IsEnvironment("Test"))
        {
            return;
        }
        var sharedPath = builder.Configuration["OperatorDataProtection:SharedDirectory"];
        var thumbprint = builder.Configuration["OperatorDataProtection:CertificateThumbprint"];
        if (string.IsNullOrWhiteSpace(sharedPath) || string.IsNullOrWhiteSpace(thumbprint))
        {
            throw new InvalidOperationException("A shared, encrypted operator key ring is required.");
        }
        protection.PersistKeysToFileSystem(new DirectoryInfo(sharedPath)).ProtectKeysWithCertificate(thumbprint);
    }

    private static void ConfigureBrowser(WebApplicationBuilder builder)
    {
        ConfigureDataProtection(builder);
        builder.Services.AddAntiforgery(options =>
        {
            options.HeaderName = "X-CSRF";
            options.Cookie.Name = "__Host-sankrav-operator-xsrf";
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.HttpOnly = true;
        });
        builder.Services.ConfigureHttpJsonOptions(options =>
        {
            options.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            options.SerializerOptions.RespectNullableAnnotations = true;
            options.SerializerOptions.RespectRequiredConstructorParameters = true;
            options.SerializerOptions.AllowDuplicateProperties = false;
        });
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddPolicy("operator-login", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
            options.AddPolicy("operator-step-up", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1) }));
        });
    }

}
