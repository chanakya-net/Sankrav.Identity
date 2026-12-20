using System.Security.Cryptography;
using Microsoft.AspNetCore.Antiforgery;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed class OperatorSessions(
    NpgsqlDataSource database,
    OperatorDirectory directory,
    OperatorContext actor,
    TimeProvider clock,
    IAntiforgery antiforgery,
    IConfiguration config)
{
    private const string Cookie = "__Host-sankrav-operator";
    private const string SessionGrant = "session";
    private static CookieOptions Options => new()
    {
        Secure = true,
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Path = "/"
    };

    internal static void Map(WebApplication app)
    {
        app.MapGet("/admin/v1/session/start", (HttpContext ctx, IAntiforgery csrf) =>
            Results.Ok(new { csrf = csrf.GetAndStoreTokens(ctx).RequestToken }));
        app.MapPost("/admin/v1/session/login", (HttpContext ctx, Login login, OperatorSessions sessions) =>
            sessions.LoginAsync(ctx, login)).RequireRateLimiting("operator-login");
    }

    internal static void MapAuthorized(RouteGroupBuilder api)
    {
        api.MapGet("/session", (HttpContext ctx, OperatorSessions sessions) => sessions.Describe(ctx)).RequireGrant(SessionGrant);
        api.MapPost("/session/logout", (HttpContext ctx, OperatorSessions sessions) => sessions.LogoutAsync(ctx))
            .RequireGrant(SessionGrant);
    }

    internal static async ValueTask<object?> AuthorizeAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        var ctx = invocation.HttpContext;
        var service = ctx.RequestServices.GetRequiredService<OperatorSessions>();
        var now = service.UtcNow;
        if (!await service.RestoreAsync(ctx, now))
        {
            return Results.Unauthorized();
        }
        var grant = ctx.GetEndpoint()?.Metadata.GetMetadata<Grant>()?.Permission;
        if (!service.Permitted(grant) || (!HttpMethods.IsGet(ctx.Request.Method) && !await service.ValidateAsync(ctx)))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        if (grant != SessionGrant && !await service.TouchAsync(now, ctx.RequestAborted))
        {
            return Results.Unauthorized();
        }
        return await next(invocation);
    }

    private DateTimeOffset UtcNow => clock.GetUtcNow();

    private async Task<bool> TouchAsync(DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = database.CreateCommand("""
            UPDATE admin.session SET last_seen=greatest(last_seen,$2)
            WHERE id=$1 AND revoked IS NULL AND last_seen > $2-interval '15 minutes' AND created > $2-interval '4 hours'
            """);
        cmd.Parameters.AddWithValue(actor.SessionId);
        cmd.Parameters.AddWithValue(now);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    private Task<bool> ValidateAsync(HttpContext ctx) => antiforgery.IsRequestValidAsync(ctx);

    private bool Permitted(string? grant) => grant == SessionGrant || (grant is not null && actor.Grants.Contains(grant));

    private IResult Describe(HttpContext ctx) => Results.Ok(new
    {
        actor.Name,
        actor.Grants,
        environment = ctx.RequestServices.GetRequiredService<IHostEnvironment>().EnvironmentName,
        accountOrigin = config["AccountOrigin"],
        csrf = antiforgery.GetAndStoreTokens(ctx).RequestToken
    });

    private async Task<IResult> LoginAsync(HttpContext ctx, Login login)
    {
        if (!await ValidateAsync(ctx))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        if (login.Name is not { Length: > 0 and <= 50 } || login.Password is not { Length: >= 12 and <= 256 }
            || login.Code is not { Length: 6 } || !login.Code.All(char.IsAsciiDigit))
        {
            return Results.Unauthorized();
        }
        var now = clock.GetUtcNow();
        var ct = ctx.RequestAborted;
        var account = directory.Verify(login, now, out var step);
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var name = directory.Find(login.Name)?.Name ?? "unknown";
        var handle = RandomNumberGenerator.GetBytes(32);
        var session = Guid.NewGuid();
        if (account is null || !await ClaimStepAsync(connection, name, step, ct))
        {
            await OperatorAudit.WriteAsync(connection, name, "login", "Rejected", ct);
            await tx.CommitAsync(ct);
            return Results.Unauthorized();
        }
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO admin.session(id,digest,operator_name,version,created,last_seen)
            VALUES ($1,$2,$3,$4,$5,$5)
            """;
        command.Parameters.AddWithValue(session);
        command.Parameters.AddWithValue(SHA256.HashData(handle));
        command.Parameters.AddWithValue(name);
        command.Parameters.AddWithValue(account.Version);
        command.Parameters.AddWithValue(now);
        await command.ExecuteNonQueryAsync(ct);
        await OperatorAudit.WriteAsync(connection, name, "login", "Authenticated with MFA", ct);
        await tx.CommitAsync(ct);
        actor.Attach(ctx, account, session);
        ctx.Response.Cookies.Append(Cookie, Convert.ToHexString(handle), Options);
        return Describe(ctx);
    }

    private static async Task<bool> ClaimStepAsync(NpgsqlConnection connection, string name, long step, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.last_factor(operator_name, step) VALUES ($1,$2)
            ON CONFLICT (operator_name) DO UPDATE SET step=EXCLUDED.step WHERE last_factor.step < EXCLUDED.step
            """;
        cmd.Parameters.AddWithValue(name);
        cmd.Parameters.AddWithValue(step);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    private async Task<bool> RestoreAsync(HttpContext ctx, DateTimeOffset now)
    {
        var cookie = ctx.Request.Cookies[Cookie];
        if (cookie is not { Length: 64 } || !cookie.All(char.IsAsciiHexDigit))
        {
            return false;
        }
        await using var cmd = database.CreateCommand("""
            SELECT id,operator_name,version FROM admin.session
            WHERE digest=$1 AND revoked IS NULL AND last_seen > $2-interval '15 minutes' AND created > $2-interval '4 hours'
            """);
        cmd.Parameters.AddWithValue(SHA256.HashData(Convert.FromHexString(cookie)));
        cmd.Parameters.AddWithValue(now);
        await using var reader = await cmd.ExecuteReaderAsync(ctx.RequestAborted);
        if (!await reader.ReadAsync(ctx.RequestAborted) || directory.Find(reader.GetString(1)) is not { } account
            || reader.GetGuid(2) != account.Version)
        {
            ctx.Response.Cookies.Delete(Cookie, Options);
            return false;
        }
        actor.Attach(ctx, account, reader.GetGuid(0));
        return true;
    }

    private async Task<IResult> LogoutAsync(HttpContext ctx)
    {
        var ct = ctx.RequestAborted;
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE admin.session SET revoked=$1 WHERE id=$2 AND revoked IS NULL";
        cmd.Parameters.AddWithValue(clock.GetUtcNow());
        cmd.Parameters.AddWithValue(actor.SessionId);
        await cmd.ExecuteNonQueryAsync(ct);
        await OperatorAudit.WriteAsync(connection, actor.Name, "logout", "Session ended", ct);
        await tx.CommitAsync(ct);
        ctx.Response.Cookies.Delete(Cookie, Options);
        return Results.NoContent();
    }
}
