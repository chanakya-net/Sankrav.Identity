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
        api.MapPost("/session/step-up", (HttpContext ctx, StepUp input, OperatorSessions sessions) =>
            sessions.StepUpAsync(ctx, input)).RequireGrant(SessionGrant).RequireRateLimiting("operator-step-up");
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
        var requirement = ctx.GetEndpoint()?.Metadata.GetMetadata<Grant>();
        var grant = requirement?.Permission;
        if (!service.Permitted(grant, requirement?.ProductScoped is true)
            || (!HttpMethods.IsGet(ctx.Request.Method) && !await service.ValidateAsync(ctx)))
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

    private bool Permitted(string? grant, bool productScoped) => grant == SessionGrant
        || (grant is not null && actor.Grants.Contains(grant)
            && (actor.Global || productScoped || grant == "users.read" || grant.StartsWith("sessions.", StringComparison.Ordinal)
                || grant.StartsWith("cases.", StringComparison.Ordinal)));

    private IResult Describe(HttpContext ctx) => Results.Ok(new
    {
        actor.Name,
        actor.Id,
        actor.Version,
        actor.SessionId,
        actor.Grants,
        actor.ProductScopes,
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
        if (!Valid(login))
        {
            return Results.Unauthorized();
        }
        var now = clock.GetUtcNow();
        var ct = ctx.RequestAborted;
        await using var connection = await directory.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var (account, step) = await directory.VerifyAsync(connection, login, now, ct);
        if (account is null || !await ClaimStepAsync(connection, account.Name, step, ct))
        {
            await OperatorAudit.WriteAsync(connection, account?.Name ?? "unknown", "login", "Rejected", ct);
            await tx.CommitAsync(ct);
            return Results.Unauthorized();
        }
        var issued = await IssueAsync(connection, account, now, now, ct);
        await OperatorAudit.WriteAsync(connection, account.Name, "login", "Authenticated with MFA", ct);
        await tx.CommitAsync(ct);
        return Complete(ctx, account, issued);
    }

    private static bool Valid(Login login) => login.Name is { Length: > 0 and <= 50 }
        && login.Password is { Length: >= 12 and <= 256 }
        && login.Code is { Length: 6 } && login.Code.All(char.IsAsciiDigit);

    private async Task<IResult> StepUpAsync(HttpContext ctx, StepUp input)
    {
        var login = new Login(actor.Name, input.Password, input.Code);
        if (!Valid(login) || !actor.Grants.Contains(input.Grant) || input.OperationId == Guid.Empty
            || input.Intent is not { Length: > 0 and <= 4096 })
        {
            return Results.BadRequest();
        }
        var now = clock.GetUtcNow();
        var ct = ctx.RequestAborted;
        await using var connection = await directory.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var (account, step) = await directory.VerifyAsync(connection, login, now, ct);
        if (account is null || !await actor.LockGrantAsync(connection, input.Grant, ct)
            || !await ClaimStepAsync(connection, account.Name, step, ct))
        {
            await OperatorAudit.WriteAsync(connection, actor.Name, "step-up", "Rejected", ct);
            await tx.CommitAsync(ct);
            return Results.StatusCode(403);
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE admin.session SET revoked=$1 WHERE id=$2 RETURNING created";
        cmd.Parameters.AddWithValue(now);
        cmd.Parameters.AddWithValue(actor.SessionId);
        var created = (DateTime)(await cmd.ExecuteScalarAsync(ct))!;
        var issued = await IssueAsync(connection, account, created, now, ct);
        await using var proof = connection.CreateCommand();
        proof.CommandText = """
            INSERT INTO admin.operator_proof(session_id,operation_id,grant_name,intent_hash,expires)
            VALUES ($1,$2,$3,$4,$5)
            """;
        proof.Parameters.AddWithValue(issued.Id);
        proof.Parameters.AddWithValue(input.OperationId);
        proof.Parameters.AddWithValue(input.Grant);
        proof.Parameters.AddWithValue(OperatorContext.IntentHash(input.Intent));
        proof.Parameters.AddWithValue(now.AddMinutes(5));
        await proof.ExecuteNonQueryAsync(ct);
        await OperatorAudit.WriteAsync(connection, account.Name, "step-up", input.Grant, ct);
        await tx.CommitAsync(ct);
        return Complete(ctx, account, issued);
    }

    private static async Task<IssuedSession> IssueAsync(NpgsqlConnection connection, OperatorAccount account,
        DateTimeOffset created, DateTimeOffset now, CancellationToken ct)
    {
        var handle = RandomNumberGenerator.GetBytes(32);
        var session = Guid.NewGuid();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO admin.session(id,digest,operator_name,version,created,last_seen,operator_id)
            VALUES ($1,$2,$3,$4,$5,$6,$7)
            """;
        command.Parameters.AddWithValue(session);
        command.Parameters.AddWithValue(SHA256.HashData(handle));
        command.Parameters.AddWithValue(account.Name);
        command.Parameters.AddWithValue(account.Version);
        command.Parameters.AddWithValue(created);
        command.Parameters.AddWithValue(now);
        command.Parameters.AddWithValue(account.Id);
        await command.ExecuteNonQueryAsync(ct);
        return new IssuedSession(session, handle);
    }

    private IResult Complete(HttpContext ctx, OperatorAccount account, IssuedSession issued)
    {
        actor.Attach(ctx, account, issued.Id);
        ctx.Response.Cookies.Append(Cookie, Convert.ToHexString(issued.Handle), Options);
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
            SELECT s.id,o.id,o.name,o.version,o.grants,o.product_scopes FROM admin.session s
            JOIN admin.operator_account o ON o.id=s.operator_id AND o.version=s.version AND o.state='active'
            WHERE s.digest=$1 AND s.revoked IS NULL
                AND s.last_seen>$2-interval '15 minutes' AND s.created>$2-interval '4 hours'
            """);
        cmd.Parameters.AddWithValue(SHA256.HashData(Convert.FromHexString(cookie)));
        cmd.Parameters.AddWithValue(now);
        await using var reader = await cmd.ExecuteReaderAsync(ctx.RequestAborted);
        if (!await reader.ReadAsync(ctx.RequestAborted))
        {
            ctx.Response.Cookies.Delete(Cookie, Options);
            return false;
        }
        actor.Attach(ctx, new OperatorAccount(reader.GetGuid(1), reader.GetString(2), reader.GetGuid(3),
            reader.GetFieldValue<string[]>(4), reader.GetFieldValue<string[]>(5)), reader.GetGuid(0));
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

internal sealed record IssuedSession(Guid Id, byte[] Handle);
internal sealed record StepUp(string Password, string Code, string Grant, Guid OperationId, string Intent)
{
    public override string ToString() => nameof(StepUp);
}
