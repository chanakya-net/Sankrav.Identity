using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record RecoveryRequest(Guid OperationId, Guid Target, Guid Version, string IncidentRef);
internal sealed record RecoveryReview(Guid OperationId, string Reason);

internal static class OperatorRecovery
{
    internal static void Map(RouteGroupBuilder api)
    {
        api.MapPost("/operator-recovery", RequestAsync).RequireGrant("operators.recover");
        api.MapPost("/operator-recovery/{id:guid}/approve", ReviewAsync).RequireGrant("roles.approve");
        api.MapPost("/operator-recovery/{id:guid}/cancel", CancelAsync).RequireGrant("operators.recover");
        api.MapGet("/operator-recovery", ListAsync).RequireGrant("operators.read");
    }

    private static async Task<IResult> RequestAsync(
        RecoveryRequest input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("operators.read") || input.OperationId == Guid.Empty
            || input.Target == actor.Id || !OperatorContext.ValidReason(input.IncidentRef))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorManagement.LockGovernanceAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, "operators.recover", ct))
        {
            return Results.StatusCode(403);
        }
        var intent = $"{input.Target:D}|{input.Version:D}|{input.IncidentRef}";
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "operator.recovery", intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(conn, "operators.recover", input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.operator_recovery(id,target,target_version,proposer,proposer_version,incident_ref)
            SELECT $1,id,version,$2,$3,$4 FROM admin.operator_account WHERE id=$5 AND version=$6 AND state IN ('active','recovery_pending')
            ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(input.IncidentRef);
        cmd.Parameters.AddWithValue(input.Target);
        cmd.Parameters.AddWithValue(input.Version);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator.recovery.request",
            $"{input.Target:D} · {input.OperationId:D} · {input.IncidentRef.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<IResult> ReviewAsync(
        Guid id, RecoveryReview input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("operators.read") || input.OperationId == Guid.Empty
            || !OperatorContext.ValidReason(input.Reason))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorManagement.LockGovernanceAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, "roles.approve", ct))
        {
            return Results.StatusCode(403);
        }
        var intent = $"{id:D}|{input.Reason}";
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "operator.recovery.approve", intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(conn, "roles.approve", input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE admin.operator_recovery r SET reviewer=$1,reviewer_version=$2,reviewed=now()
            WHERE id=$3 AND target<>$1 AND proposer<>$1 AND reviewer IS NULL AND cancelled IS NULL AND activated IS NULL
              AND recorded>now()-interval '7 days'
              AND EXISTS (SELECT 1 FROM admin.operator_account o WHERE o.id=r.proposer AND o.version=r.proposer_version
                AND o.state='active' AND 'operators.recover'=ANY(o.grants))
              AND EXISTS (SELECT 1 FROM admin.operator_account t WHERE t.id=r.target AND t.version=r.target_version
                    AND t.state IN ('active','recovery_pending'))
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(id);
        cmd.CommandText += " RETURNING target,target_version";
        Guid target;
        Guid version;
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return Results.Conflict();
            }
            target = reader.GetGuid(0);
            version = reader.GetGuid(1);
        }
        if (!await SuspendForRecoveryAsync(conn, id, target, version, ct))
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator.recovery.approve",
            $"{id:D} · {input.OperationId:D} · {input.Reason.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<bool> SuspendForRecoveryAsync(
        NpgsqlConnection conn, Guid recovery, Guid target, Guid version, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH changed AS (
                UPDATE admin.operator_account SET state='recovery_pending',version=gen_random_uuid()
                WHERE id=$1 AND state IN ('active','recovery_pending') AND version=$2 RETURNING version
            )
            UPDATE admin.operator_recovery SET target_version=(SELECT version FROM changed)
            WHERE id=$3 AND EXISTS (SELECT 1 FROM changed)
            """;
        cmd.Parameters.AddWithValue(target);
        cmd.Parameters.AddWithValue(version);
        cmd.Parameters.AddWithValue(recovery);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return false;
        }
        cmd.Parameters.Clear();
        cmd.CommandText = """
            SELECT count(*) FROM admin.operator_account WHERE state='active' AND '*'=ANY(product_scopes)
                AND ARRAY['operators.read','operators.recover','roles.read','roles.propose','roles.approve']::text[] <@ grants
            """;
        if (await cmd.ExecuteScalarAsync(ct) is not long count || count < 2)
        {
            return false;
        }
        cmd.CommandText = "UPDATE admin.session SET revoked=now() WHERE operator_id=$1 AND revoked IS NULL";
        cmd.Parameters.AddWithValue(target);
        await cmd.ExecuteNonQueryAsync(ct);
        return true;
    }

    private static async Task<IResult> CancelAsync(
        Guid id, RecoveryReview input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("operators.read") || input.OperationId == Guid.Empty
            || !OperatorContext.ValidReason(input.Reason))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorManagement.LockGovernanceAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, "operators.recover", ct))
        {
            return Results.StatusCode(403);
        }
        var intent = $"{id:D}|cancel|{input.Reason}";
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "operator.recovery.cancel", intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(conn, "operators.recover", input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE admin.operator_recovery SET cancelled=now()
            WHERE id=$1 AND target<>$2 AND cancelled IS NULL AND activated IS NULL
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        // Cancellation leaves a recovery-pending operator frozen. Only reviewed deployment enrollment restores access.
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator.recovery.cancel",
            $"{id:D} · {input.OperationId:D} · {input.Reason.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<IResult> ListAsync(NpgsqlDataSource db, IConfiguration config, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT r.id,o.name,r.proposer,r.incident_ref,r.recorded,r.reviewed IS NOT NULL,r.target,
                (coalesce(r.reviewed,r.recorded)<=now()-interval '7 days' OR p.version<>r.proposer_version OR p.state<>'active'
                OR NOT ('operators.recover'=ANY(p.grants)) OR o.version<>r.target_version
                OR (r.reviewer IS NOT NULL AND (v.version<>r.reviewer_version OR v.state<>'active'
                    OR NOT ('roles.approve'=ANY(v.grants))))) AS stale,r.reviewer,r.notice_at,r.notice_at<=now()-interval '24 hours'
            FROM admin.operator_recovery r JOIN admin.operator_account o ON o.id=r.target
                JOIN admin.operator_account p ON p.id=r.proposer
                LEFT JOIN admin.operator_account v ON v.id=r.reviewer
            WHERE r.activated IS NULL AND r.cancelled IS NULL ORDER BY stale,r.recorded,r.id LIMIT 50
            """);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        while (await reader.ReadAsync(ct))
        {
            items.Add(new
            {
                id = reader.GetGuid(0),
                name = reader.GetString(1),
                proposer = reader.GetGuid(2),
                incidentRef = reader.GetString(3),
                recorded = reader.GetDateTime(4),
                approved = reader.GetBoolean(5),
                target = reader.GetGuid(6),
                stale = reader.GetBoolean(7),
                reviewer = reader.IsDBNull(8) ? (Guid?)null : reader.GetGuid(8),
                notified = reader.IsDBNull(9) ? (DateTime?)null : reader.GetDateTime(9),
                elapsed = !reader.IsDBNull(10) && reader.GetBoolean(10)
            });
        }
        return Results.Ok(new { items, enrollment = OperatorEnrollment.Enabled(config) });
    }
}
