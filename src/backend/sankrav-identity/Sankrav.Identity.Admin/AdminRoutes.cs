using System.Security.Cryptography;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal static class AdminRoutes
{
    internal static void Map(WebApplication app)
    {
        app.Use(ProtectAsync);
        app.UseStaticFiles();
        app.UseRateLimiter();
        app.MapGet("/health/ready", ReadyAsync);
        OperatorSessions.Map(app);
        var api = app.MapGroup("/admin/v1").AddEndpointFilter(OperatorSessions.AuthorizeAsync);
        OperatorSessions.MapAuthorized(api);
        OperatorEnrollment.Map(app, api);
        OperatorManagement.Map(api);
        OperatorInvitations.Map(api);
        OperatorRecovery.Map(api);
        AccountDirectory.Map(api);
        CustomerSessions.Map(api);
        AccountCommands.Map(api);
        OperatorAudit.Map(api);
        AuditReports.Map(api);
        DeliveryHistory.Map(api);
        WorkspaceEndpoints.Map(api);
        ServerDirectory.Map(app.MapGroup("/admin/v1")
            .AddEndpointFilter(ServerDirectory.AuditDeniedAsync)
            .AddEndpointFilter(OperatorSessions.AuthorizeAsync));
        CaseEndpoints.Map(api);
        CaseCustody.Map(api);
    }

    private static async Task<IResult> ReadyAsync(NpgsqlDataSource database, OperatorDirectory directory, CancellationToken ct)
    {
        await using var cmd = database.CreateCommand("SELECT 1 FROM admin.schema_migration WHERE version=4");
        if (await cmd.ExecuteScalarAsync(ct) is null)
        {
            return Results.StatusCode(503);
        }
        await using var authentication = directory.Database.CreateCommand("""
            SELECT count(*) FROM admin.operator_account o JOIN admin.operator_factor f ON f.operator_id=o.id
            WHERE o.state='active' AND '*'=ANY(o.product_scopes)
                AND ARRAY['operators.read','operators.recover','roles.read','roles.propose','roles.approve']::text[] <@ o.grants
            """);
        return await authentication.ExecuteScalarAsync(ct) is long count && count >= 2
            ? Results.Ok()
            : Results.StatusCode(503);
    }

    private static async Task ProtectAsync(HttpContext context, RequestDelegate next)
    {
        // Azure checks readiness inside its network without HTTPS. The answer is only a status code.
        if (!context.Request.IsHttps && !context.Request.Path.StartsWithSegments("/health"))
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
        catch (PostgresException e) when (!context.Response.HasStarted && e.SqlState == PostgresErrorCodes.UniqueViolation
            && e.ConstraintName == "ux_mandatory_mfa_requires_enrollment")
        {
            context.Response.StatusCode = 409;
        }
        catch (Exception e) when (!context.Response.HasStarted && e is NpgsqlException or TimeoutException)
        {
            context.Response.StatusCode = 503;
        }
    }
}
