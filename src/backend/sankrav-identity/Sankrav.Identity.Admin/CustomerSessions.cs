using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Portal;

namespace Sankrav.Identity.Admin;

internal sealed class CustomerSessions(
    NpgsqlDataSource database,
    OperatorContext actor,
    IDataProtectionProvider keys,
    IHostEnvironment environment,
    TimeProvider clock,
    IOptions<SessionsEventsOptions> settings)
{
    private const string Read = "sessions.read";
    private const string Revoke = "sessions.revoke";
    private const string Root = "/users/{subject:guid}/sessions";
    private const string Target = Root + "/{reference}";
    private readonly SessionInquiry _inquiry = new(keys, actor, environment.EnvironmentName);
    private sealed record Approval(string Digest, DateTimeOffset Until);
    private bool Reader => actor.Grants.Contains(Read) && actor.Grants.Contains("users.read");
    private static IResult Denied => Results.StatusCode(StatusCodes.Status403Forbidden);

    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet(Root, (Guid subject, string? state, string? cursor, CustomerSessions service, CancellationToken ct) =>
            service.ListAsync(subject, state ?? "active", cursor, ct)).RequireGrant(Read);
        api.MapPost(Target + "/review",
            (Guid subject, string reference, SessionReview input, CustomerSessions service, CancellationToken ct) =>
                service.ReviewAsync(subject, reference, input, ct)).RequireGrant(Revoke);
        api.MapPost(Target + "/revoke",
            (Guid subject, string reference, SessionDecision input, CustomerSessions service, CancellationToken ct) =>
                service.RevokeAsync(subject, reference, input, ct)).RequireGrant(Revoke);
        api.MapGet("/session-receipts/{operation:guid}",
            (Guid operation, CustomerSessions service, CancellationToken ct) => service.ReceiptAsync(operation, ct)).RequireGrant(Read);
    }

    private static string Digest(Guid subject, string reference, Guid operation, string reason, string version) =>
        Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { subject, reference, operation, reason, version })));

    private async Task<IResult> ListAsync(Guid subject, string state, string? cursor, CancellationToken ct)
    {
        await using var db = await database.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        if (!Reader || !await actor.LockGrantAsync(db, Read, ct))
        {
            return Denied;
        }
        var result = await _inquiry.ListAsync(db, subject, state, cursor, ct);
        await OperatorAudit.WriteAsync(db, actor.Name, Read, subject.ToString(), ct);
        await tx.CommitAsync(ct);
        return result;
    }

    private async Task<IResult> ReviewAsync(Guid subject, string reference, SessionReview input, CancellationToken ct)
    {
        if (input.OperationId == Guid.Empty || input.Reason is not ("reported_lost_device" or "suspected_compromise" or "customer_request"))
        {
            return Results.BadRequest();
        }
        var pointer = _inquiry.Read<SessionPointer>(subject, "target", reference);
        if (pointer is null || !Reader)
        {
            return Results.NotFound();
        }
        await using var db = await database.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(db, Revoke, ct))
        {
            return Denied;
        }
        var view = await _inquiry.FindAsync(db, subject, pointer, reference, ct);
        if (view is null)
        {
            return Results.NotFound();
        }
        if (!view.Active)
        {
            return Results.Ok(new { outcome = "ended" });
        }
        if (view.Clients.Any(c => string.IsNullOrWhiteSpace(c.Product)))
        {
            return Results.Conflict();
        }
        var remaining = actor.Global ? await RemainingAsync(db, subject, ct) : (int?)null;
        var digest = Digest(subject, reference, input.OperationId, input.Reason, view.Version);
        var reviewRef = _inquiry.Seal(subject, "approval", new Approval(digest, clock.GetUtcNow().AddMinutes(5)));
        await OperatorAudit.WriteAsync(db, actor.Name, "sessions.review", $"{subject} {input.OperationId}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { view, remaining, reviewRef, intent = Convert.ToHexString(OperatorContext.IntentHash(reviewRef)) });
    }

    private async Task<IResult> RevokeAsync(Guid subject, string reference, SessionDecision input, CancellationToken ct)
    {
        var pointer = _inquiry.Read<SessionPointer>(subject, "target", reference);
        var approval = _inquiry.Read<Approval>(subject, "approval", input.ReviewRef);
        var digest = Digest(subject, reference, input.OperationId, input.Reason, input.ExpectedVersion);
        if (!Reader || pointer is null || approval is null || digest != approval.Digest)
        {
            return Results.Conflict();
        }
        var hash = OperatorContext.IntentHash(input.ReviewRef);
        await using var db = await database.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(db, Revoke, ct))
        {
            return Denied;
        }
        await using var guard = db.CreateCommand();
        guard.CommandText = "SELECT pg_advisory_xact_lock(hashtextextended($1,0))";
        guard.Parameters.AddWithValue(input.OperationId.ToString("D"));
        await guard.ExecuteNonQueryAsync(ct);
        var prior = await ReadReceiptAsync(db, input.OperationId, hash, ct);
        if (prior is not null)
        {
            return prior;
        }
        await using var target = db.CreateCommand();
        target.CommandText = """
            SELECT 1 FROM "AspNetUsers" WHERE "Id"=@subject FOR UPDATE;
            SELECT 1 FROM identity_provider_sessions WHERE actor=@subject AND session_id=@sid FOR UPDATE;
            SELECT 1 FROM identity_session_client_bindings WHERE subject=@subject AND session_id=@sid ORDER BY client_id FOR UPDATE
            """;
        target.Parameters.AddWithValue("subject", subject);
        target.Parameters.AddWithValue("sid", pointer.Sid);
        await target.ExecuteNonQueryAsync(ct);
        var now = clock.GetUtcNow();
        if (approval.Until <= now || !await actor.LockProofAsync(db, Revoke, input.OperationId, Convert.ToHexString(hash), ct))
        {
            return Denied;
        }
        var view = await _inquiry.FindAsync(db, subject, pointer, reference, ct);
        if (view is null)
        {
            return Results.NotFound();
        }
        if (!view.Active)
        {
            return Results.Ok(new { outcome = "ended" });
        }
        if (view.Version != input.ExpectedVersion)
        {
            return Results.Conflict();
        }
        var remaining = actor.Global ? await RemainingAsync(db, subject, ct) : -1;
        var events = await RevokeTargetAsync(db, subject, pointer.Sid, now, ct);
        var products = view.Clients.Select(c => c.Product).Distinct(StringComparer.Ordinal).ToArray();
        if (events is null || events.Length != products.Length)
        {
            return Results.Conflict();
        }
        await RecordAsync(db, input, new(subject, products, events, remaining, now), hash, ct);
        await OperatorAudit.WriteAsync(db, actor.Name, Revoke, $"{subject} {input.OperationId} {input.Reason}", ct);
        var result = await ReadReceiptAsync(db, input.OperationId, hash, ct);
        await tx.CommitAsync(ct);
        return result!;
    }

    private static async Task<int> RemainingAsync(NpgsqlConnection db, Guid subject, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand();
        cmd.CommandText = $"""
            SELECT greatest(count(*)::integer - 1,0) FROM identity_provider_sessions ps
            JOIN "AspNetUsers" u ON ps.actor=u."Id" AND ps.security_revision=u.security_revision
            WHERE ps.actor=$1 AND revoked_at_utc IS NULL AND least(idle_expires_at_utc,absolute_expires_at_utc,
                ({SessionLifetimePolicySql.Expiry}))>statement_timestamp()
            """;
        cmd.Parameters.AddWithValue(subject);
        return (int)(await cmd.ExecuteScalarAsync(ct))!;
    }

    private async Task<Guid[]?> RevokeTargetAsync(NpgsqlConnection db, Guid subject, string sid, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand();
        cmd.CommandText = ProviderSessionStore.SignOutOneSessionSql;
        ProviderSessionStore.BindRevocation(cmd, subject, sid, "operator_revocation", now, null);
        var horizon = settings.Value.TombstoneRetention;
        cmd.Parameters.AddWithValue("retain_until", now.Add(horizon.TotalDays < 37 ? TimeSpan.FromDays(37) : horizon));
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) && reader.GetBoolean(0) ? reader.GetFieldValue<Guid[]>(1) : null;
    }

    private sealed record Decision(Guid Subject, string[] Products, Guid[] Events, int Remaining, DateTimeOffset Now);

    private async Task RecordAsync(NpgsqlConnection db, SessionDecision input, Decision decision, byte[] hash, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.session_decision
                (operator_id,operation,subject,fingerprint,target_version,reason,products,events,remaining,recorded)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(decision.Subject);
        cmd.Parameters.AddWithValue(hash);
        cmd.Parameters.AddWithValue(input.ExpectedVersion);
        cmd.Parameters.AddWithValue(input.Reason);
        cmd.Parameters.AddWithValue(decision.Products);
        cmd.Parameters.AddWithValue(decision.Events);
        cmd.Parameters.AddWithValue(decision.Remaining);
        cmd.Parameters.AddWithValue(decision.Now);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private async Task<IResult> ReceiptAsync(Guid operation, CancellationToken ct)
    {
        await using var db = await database.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        if (!Reader || !await actor.LockGrantAsync(db, Revoke, ct))
        {
            return Denied;
        }
        return await ReadReceiptAsync(db, operation, null, ct) ?? Results.NotFound();
    }

    private async Task<IResult?> ReadReceiptAsync(NpgsqlConnection db, Guid operation, byte[]? hash, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand();
        cmd.CommandText = """
            SELECT d.fingerprint,d.products,d.remaining,d.recorded,p.name,o.status,o.event_delivered_at_utc,o.delivered_at_utc,
                a.applied_at
            FROM admin.session_decision d LEFT JOIN LATERAL unnest(d.products) p(name) ON true
            LEFT JOIN identity_event_outbox o ON o.id=ANY(d.events) AND o.product=p.name
            LEFT JOIN identity_event_applications a ON a.event_id=o.id AND a.product=p.name
            WHERE d.operator_id=$1 AND d.operation=$2 ORDER BY p.name
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(operation);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }
        if (hash is not null && !CryptographicOperations.FixedTimeEquals(hash, reader.GetFieldValue<byte[]>(0)))
        {
            return Results.Conflict();
        }
        var scope = reader.GetFieldValue<string[]>(1);
        if (!actor.Global && (scope.Length == 0 || !scope.All(actor.CanAccessProduct)))
        {
            return Results.NotFound();
        }
        var remaining = actor.Global && reader.GetInt32(2) >= 0 ? reader.GetInt32(2) : (int?)null;
        var recorded = reader.GetDateTime(3);
        var products = new List<object>();
        do
        {
            if (!reader.IsDBNull(4))
            {
                products.Add(new
                {
                    product = reader.GetString(4),
                    delivery = !reader.IsDBNull(6) ? "received" : reader.IsDBNull(5) ? "unknown" : reader.GetString(5),
                    logout = !reader.IsDBNull(7) ? "complete" : "unconfirmed",
                    application = reader.IsDBNull(8) ? "unknown" : "applied"
                });
            }
        } while (await reader.ReadAsync(ct));
        return Results.Ok(new
        {
            operationId = operation,
            outcome = "revoked",
            remaining,
            recorded,
            products,
            observed = clock.GetUtcNow()
        });
    }
}
