using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record OperatorInvite(Guid OperationId, string Name, string DeliveryRef, string Reason);
internal sealed record InvitationDecision(Guid OperationId, string Reason);

internal static class OperatorInvitations
{
    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/operator-invitations", ListAsync).RequireGrant("operators.read");
        api.MapPost("/operator-invitations", CreateAsync).RequireGrant("operators.invite");
        api.MapPost("/operator-invitations/{id:guid}/cancel", CancelAsync).RequireGrant("operators.invite");
        api.MapPost("/operator-invitations/{id:guid}/approve", ApproveAsync).RequireGrant("roles.approve");
    }

    private static async Task<IResult> ListAsync(NpgsqlDataSource db, IConfiguration config, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT i.id,o.name,i.proposer,p.name,i.expires,i.reviewed IS NOT NULL,i.reviewer
            FROM admin.operator_invitation i JOIN admin.operator_account o ON o.id=i.operator_id
                JOIN admin.operator_account p ON p.id=i.proposer
            WHERE i.cancelled IS NULL AND o.state='invited' AND i.expires>now()
            ORDER BY i.expires,i.id LIMIT 50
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
                proposerName = reader.GetString(3),
                expires = reader.GetDateTime(4),
                approved = reader.GetBoolean(5),
                reviewer = reader.IsDBNull(6) ? (Guid?)null : reader.GetGuid(6)
            });
        }
        return Results.Ok(new { items, enrollment = OperatorEnrollment.Enabled(config) });
    }

    private static async Task<IResult> CreateAsync(
        OperatorInvite input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("operators.read") || input.OperationId == Guid.Empty
            || input.Name is not { Length: > 0 and <= 50 }
            || input.Name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.'))
            || input.DeliveryRef is not { Length: > 0 and <= 100 }
            || input.DeliveryRef.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.'))
            || !OperatorContext.ValidReason(input.Reason))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorManagement.LockGovernanceAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, "operators.invite", ct))
        {
            return Results.StatusCode(403);
        }
        var intent = $"{input.Name}|{input.DeliveryRef}|{input.Reason}";
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "invite.invite", intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(conn, "operators.invite", input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
            VALUES (gen_random_uuid(),$1,gen_random_uuid(),'invited',ARRAY[]::text[],ARRAY[]::text[])
            ON CONFLICT(name) DO UPDATE SET version=gen_random_uuid()
            WHERE operator_account.state='invited'
                AND NOT EXISTS (SELECT 1 FROM admin.operator_invitation i
                    WHERE i.operator_id=operator_account.id AND i.cancelled IS NULL AND i.expires>now())
            RETURNING id
            """;
        cmd.Parameters.AddWithValue(input.Name);
        if (await cmd.ExecuteScalarAsync(ct) is not Guid target)
        {
            return Results.Conflict();
        }
        cmd.Parameters.Clear();
        cmd.CommandText = """
            UPDATE admin.operator_invitation SET cancelled=now()
            WHERE operator_id=$1 AND cancelled IS NULL AND expires<=now()
            """;
        cmd.Parameters.AddWithValue(target);
        await cmd.ExecuteNonQueryAsync(ct);
        cmd.Parameters.Clear();
        cmd.CommandText = """
            INSERT INTO admin.operator_invitation(id,operator_id,proposer,delivery_ref,expires,proposer_version)
            VALUES ($1,$2,$3,$4,now()+interval '24 hours',$5) ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(target);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(input.DeliveryRef);
        cmd.Parameters.AddWithValue(actor.Version);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator.invite",
            $"{target:D} · {input.OperationId:D} · {input.Reason.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<IResult> CancelAsync(
        Guid id, InvitationDecision input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("operators.read") || input.OperationId == Guid.Empty
            || !OperatorContext.ValidReason(input.Reason))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await OperatorManagement.LockGovernanceAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, "operators.invite", ct))
        {
            return Results.StatusCode(403);
        }
        var intent = $"{id:D}|cancel|{input.Reason}";
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "invite.cancel", intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(conn, "operators.invite", input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE admin.operator_invitation SET cancelled=now()
            WHERE id=$1 AND proposer=$2 AND cancelled IS NULL
                AND EXISTS (SELECT 1 FROM admin.operator_account o WHERE o.id=operator_id AND o.state='invited')
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator.invite.cancel",
            $"{id:D} · {input.OperationId:D} · {input.Reason.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<IResult> ApproveAsync(
        Guid id, InvitationDecision input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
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
        var intent = $"{id:D}|approve|{input.Reason}";
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "invite.approve", intent, ct);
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
            UPDATE admin.operator_invitation i SET reviewer=$1,reviewer_version=$2,reviewed=now()
            WHERE id=$3 AND proposer<>$1 AND reviewer IS NULL AND cancelled IS NULL AND expires>now()
                AND EXISTS (SELECT 1 FROM admin.operator_account o WHERE o.id=i.proposer
                    AND o.state='active' AND o.version=i.proposer_version AND 'operators.invite'=ANY(o.grants))
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(id);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator.invite.approve",
            $"{id:D} · {input.OperationId:D} · {input.Reason.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }
}
