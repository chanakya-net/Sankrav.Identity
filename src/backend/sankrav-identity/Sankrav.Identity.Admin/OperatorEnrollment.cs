using System.Security.Cryptography;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Npgsql;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Admin;

internal sealed record HandoffCommand(Guid OperationId, string Action, string Reference)
{
    internal string Intent(Guid id) => OperatorContext.CommandIntent("operator-enrollment", id.ToString("D"), Action, Reference);
}

internal sealed record EnrollmentCodes(string Name, string First, string Second)
{
    public override string ToString() => nameof(EnrollmentCodes);
}

internal sealed record EnrollmentFinish(string Ticket, string Password, string Code)
{
    public override string ToString() => nameof(EnrollmentFinish);
}

internal sealed record EnrollmentTarget(Guid Id, string Name, Guid Proposer, Guid Reviewer);
internal sealed record EnrollmentTicket(Guid Request, bool Recovery, Guid First, Guid Second, string Secret)
{
    public override string ToString() => nameof(EnrollmentTicket);
}

internal static class OperatorEnrollment
{
    private const string Invitation = "operators.invite";
    private const string Recovery = "operators.recover";
    private const string Review = "roles.approve";
    private const string Purpose = "operator-enrollment-v1";

    internal static bool Enabled(IConfiguration config) =>
        !string.IsNullOrWhiteSpace(config.GetConnectionString("OperatorEnrollmentDb"));

    internal static void Map(WebApplication app, RouteGroupBuilder api)
    {
        var enabled = Enabled(app.Configuration);
        app.MapGet("/admin/v1/enrollment", () => Results.Ok(new { enabled }));
        if (!enabled)
        {
            return;
        }
        foreach (var grant in new[] { Invitation, Recovery, Review })
        {
            api.MapPost("/operator-enrollment/{id:guid}/" + grant,
                (Guid id, HandoffCommand input, OperatorContext actor,
                    [FromKeyedServices("enrollment")] NpgsqlDataSource db, CancellationToken ct) =>
                    IssueAsync(id, grant, input, actor, db, ct)).RequireGrant(grant);
        }
        var setup = app.MapGroup("/admin/v1/enrollment").RequireRateLimiting("operator-login")
            .AddEndpointFilter(async (context, next) =>
            {
                var http = context.HttpContext;
                var csrf = http.RequestServices.GetRequiredService<IAntiforgery>();
                if (!await csrf.IsRequestValidAsync(http))
                {
                    return Results.StatusCode(403);
                }
                return await next(context);
            });
        setup.MapPost("/start", BeginAsync);
        setup.MapPost("/finish", FinishAsync);
    }

    private static async Task<IResult> IssueAsync(
        Guid id, string grant, HandoffCommand input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("operators.read") || input.OperationId == Guid.Empty
            || input.Action is not ("invite" or "recover" or "notice")
            || input.Reference.Length is < 4 or > 100
            || input.Reference.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
        {
            return Results.BadRequest();
        }
        var recovery = input.Action != "invite";
        var notice = input.Action == "notice";
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorEnrollmentStore.LockPrincipalsAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, grant, ct))
        {
            return Results.StatusCode(403);
        }
        var intent = input.Intent(id);
        var replay = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "handoff." + grant, intent, ct);
        if (replay != null)
        {
            return replay;
        }
        if (!await actor.LockProofAsync(conn, grant, input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        var target = await OperatorEnrollmentStore.EligibleAsync(conn, id, recovery, notice, ct);
        if (target == null)
        {
            return Results.Conflict();
        }
        var proposer = actor.Id == target.Proposer && grant == (recovery ? Recovery : Invitation);
        if (!proposer && (notice || actor.Id != target.Reviewer || grant != Review))
        {
            return Results.StatusCode(403);
        }
        string? code = null;
        if (notice)
        {
            if (!await OperatorEnrollmentStore.RecordNoticeAsync(conn, id, input.Reference, ct))
            {
                return Results.Conflict();
            }
        }
        else
        {
            code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await OperatorEnrollmentStore.IssueAsync(conn, id, actor.Id, input, code, ct);
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, notice ? "operator.recovery.notice" : "operator.handoff",
            $"{id:D} {input.Reference}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId, code });
    }

    private static async Task<IResult> BeginAsync(
        EnrollmentCodes input, [FromKeyedServices("enrollment")] NpgsqlDataSource db,
        IDataProtectionProvider protection, CancellationToken ct)
    {
        if (input.Name.Length is < 1 or > 50 || input.First.Length != 32 || input.Second.Length != 32 || input.First == input.Second)
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        var pair = await OperatorEnrollmentStore.FindAsync(conn, input, ct);
        if (pair == null)
        {
            return Results.Conflict();
        }
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorEnrollmentStore.LockPrincipalsAsync(conn, ct);
        var target = await OperatorEnrollmentStore.EligibleAsync(conn, pair.Request, pair.Recovery, false, ct);
        if (target?.Name != input.Name || !await OperatorEnrollmentStore.MatchAsync(conn, pair, target, false, ct))
        {
            return Results.Conflict();
        }
        var protector = protection.CreateProtector(Purpose).ToTimeLimitedDataProtector();
        var ticket = protector.Protect(System.Text.Json.JsonSerializer.Serialize(pair), TimeSpan.FromMinutes(10));
        await OperatorAudit.WriteAsync(conn, target.Name, "operator.enrollment.start", pair.Request.ToString("D"), ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { ticket, key = pair.Secret });
    }

    private static async Task<IResult> FinishAsync(
        EnrollmentFinish input, [FromKeyedServices("enrollment")] NpgsqlDataSource db,
        IDataProtectionProvider protection, CancellationToken ct)
    {
        if (input.Password.Length is < 12 or > 256 || string.IsNullOrWhiteSpace(input.Password) || input.Code.Length != 6
            || input.Ticket.Length is < 20 or > 2048)
        {
            return Results.BadRequest();
        }
        EnrollmentTicket pair;
        try
        {
            var protector = protection.CreateProtector(Purpose).ToTimeLimitedDataProtector();
            pair = System.Text.Json.JsonSerializer.Deserialize<EnrollmentTicket>(protector.Unprotect(input.Ticket))!;
        }
        catch (CryptographicException)
        {
            return Results.Conflict();
        }
        if (!TotpAlgorithm.TryVerifyCode(pair.Secret, input.Code, DateTimeOffset.UtcNow, null, out var step))
        {
            return Results.BadRequest();
        }
        var hash = new PasswordHasher<string>().HashPassword(string.Empty, input.Password);
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorEnrollmentStore.LockPrincipalsAsync(conn, ct);
        var target = await OperatorEnrollmentStore.EligibleAsync(conn, pair.Request, pair.Recovery, false, ct);
        if (target == null || !await OperatorEnrollmentStore.MatchAsync(conn, pair, target, true, ct)
            || !await OperatorEnrollmentStore.ActivateAsync(conn, target, pair, hash, step, ct))
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, target.Name, pair.Recovery ? "operator.recovery.activate" : "operator.enroll",
            pair.Request.ToString("D"), ct);
        await tx.CommitAsync(ct);
        return Results.NoContent();
    }
}
