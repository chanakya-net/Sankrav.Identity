using System.Security.Cryptography;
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
        MapRoutes(app);
        await app.RunAsync();
    }

    private static void MapRoutes(WebApplication app)
    {
        app.Use(ProtectAsync);
        app.UseStaticFiles();
        app.UseRateLimiter();
        app.MapGet("/health/ready", ReadyAsync);
        OperatorSessions.Map(app);
        var api = app.MapGroup("/admin/v1").AddEndpointFilter(OperatorSessions.AuthorizeAsync);
        OperatorSessions.MapAuthorized(api);
        AccountDirectory.Map(api);
        AccountCommands.Map(api);
        OperatorAudit.Map(api);
        WorkspaceEndpoints.Map(api);
    }

    private static void RegisterServices(WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(
            builder.Configuration.GetConnectionString("IdentityDb") ?? throw new InvalidOperationException("Missing Admin DB.")));
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddScoped<OperatorContext>();
        builder.Services.AddSingleton<OperatorDirectory>();
        builder.Services.AddScoped<OperatorSessions>();
        builder.Services.AddScoped<AccountDirectory>();
        builder.Services.AddScoped<AccountCommands>();
        builder.Services.Configure<Sankrav.Identity.Application.Events.SessionsEventsOptions>(
            builder.Configuration.GetSection("SessionsEvents"));
    }

    private static void ConfigureBrowser(WebApplicationBuilder builder)
    {
        if (builder.Environment.IsEnvironment("Local"))
        {
            builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo("/operator-keys"));
        }
        builder.Services.AddDataProtection().SetApplicationName("Sankrav.Identity.Admin");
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
        });
    }

    private static async Task<IResult> ReadyAsync(NpgsqlDataSource database, CancellationToken ct)
    {
        await using var cmd = database.CreateCommand("SELECT 1 FROM admin.session LIMIT 1");
        await cmd.ExecuteScalarAsync(ct);
        return Results.Ok();
    }

    private static async Task ProtectAsync(HttpContext context, RequestDelegate next)
    {
        if (!context.Request.IsHttps)
        {
            context.Response.StatusCode = 400;
            return;
        }
        var headers = context.Response.Headers;
        headers.CacheControl = "no-store";
        headers.XContentTypeOptions = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        headers.ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'; " +
            $"object-src 'none'; img-src 'self' data:; font-src 'self' data:; " +
            $"style-src 'self' 'nonce-{nonce}'; script-src 'self' 'nonce-{nonce}'";
        var path = context.Request.Path.Value ?? "/";
        if (HttpMethods.IsGet(context.Request.Method) && !context.Request.Path.StartsWithSegments("/admin/v1")
            && !context.Request.Path.StartsWithSegments("/health") && (!Path.HasExtension(path) || path == "/index.html"))
        {
            var env = context.RequestServices.GetRequiredService<IWebHostEnvironment>();
            var index = env.WebRootFileProvider.GetFileInfo("index.html").PhysicalPath;
            if (index is null || !File.Exists(index))
            {
                context.Response.StatusCode = 404;
                return;
            }
            var page = await File.ReadAllTextAsync(index, context.RequestAborted);
            context.Response.ContentType = "text/html; charset=utf-8";
            await context.Response.WriteAsync(page.Replace("__CSP_NONCE__", nonce, StringComparison.Ordinal), context.RequestAborted);
            return;
        }
        try
        {
            await next(context);
        }
        catch (Exception e) when (!context.Response.HasStarted && e is NpgsqlException or TimeoutException)
        {
            context.Response.StatusCode = 503;
        }
    }
}
