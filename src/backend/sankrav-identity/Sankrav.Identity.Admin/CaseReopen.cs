using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Admin;

internal static class CaseReopen
{
    internal static void Map(RouteGroupBuilder api) =>
        api.MapPost("/cases/{id:guid}/reopen", ReopenAsync).RequireGrant("cases.propose");

    private static async Task<IResult> ReopenAsync(
        Guid id, CaseChange change, OperatorContext actor, NpgsqlDataSource db, TimeProvider clock, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("cases.read", StringComparer.Ordinal)
            || !OperatorContext.ValidReason(change.Reason) || change.OperationId == Guid.Empty || change.Version < 1)
        {
            return Results.StatusCode(403);
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var intent = $"case:{id:D}:reopen:{change.Version}:{change.Reason.Trim()}:{change.Recommendation}";
        if (!await actor.LockGrantAsync(connection, "cases.propose", ct))
        {
            return Results.StatusCode(403);
        }
        var prior = await CaseReceipts.LockAndReadAsync(connection, actor.Id, change.OperationId, intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(connection, "cases.propose", change.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT u."Id" FROM "AspNetUsers" u JOIN identity_cases c ON c.actor=u."Id" WHERE c.id=$1 FOR UPDATE OF u
            """;
        cmd.Parameters.AddWithValue(id);
        if (await cmd.ExecuteScalarAsync(ct) is not Guid target)
        {
            return Results.NotFound();
        }
        var now = clock.GetUtcNow();
        cmd.CommandText = """
            UPDATE identity_cases SET state='review',version=version+1,updated_at=$3
            WHERE id=$1 AND version=$2 AND state='approved' RETURNING kind
            """;
        cmd.Parameters.AddWithValue(change.Version);
        cmd.Parameters.AddWithValue(now);
        if (await cmd.ExecuteScalarAsync(ct) is not string kind)
        {
            return Results.Conflict();
        }
        if (kind == "closure")
        {
            await RefreshDependenciesAsync(connection, id, target, now, ct);
        }
        await OperatorAudit.WriteAsync(connection, actor.Name, "case.reopened", id.ToString("D"), ct);
        await CaseReceipts.RecordAsync(connection, actor.Id, id, change, intent, ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { id, version = change.Version + 1 });
    }

    private static async Task RefreshDependenciesAsync(
        NpgsqlConnection connection, Guid id, Guid target, DateTimeOffset now, CancellationToken ct)
    {
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO identity_case_dependencies(case_id,product,status)
            SELECT $1,product,'Pending' FROM (
                SELECT product FROM identity_product_links WHERE actor=$2 AND (state='active' OR protected_history)
                UNION
                SELECT product FROM identity_session_client_bindings WHERE subject=$2 AND product<>'' AND revoked_at_utc IS NULL
            ) products ON CONFLICT DO NOTHING
            """;
        insert.Parameters.AddWithValue(id);
        insert.Parameters.AddWithValue(target);
        if (await insert.ExecuteNonQueryAsync(ct) == 0)
        {
            return;
        }
        await using var notify = connection.CreateCommand();
        notify.CommandText = AccountLifecycleStore.RequestDeletionReviewSql;
        notify.Parameters.AddWithValue("actor", target);
        notify.Parameters.AddWithValue("now", now);
        notify.Parameters.AddWithValue("payload_json", EventPayloadBuilder.DeletionReviewRequested(id.ToString("D")).Value.PayloadJson);
        notify.Parameters.AddWithValue("audit_outcome", $"deletion_review:{id:D}");
        await notify.ExecuteScalarAsync(ct);
    }
}
