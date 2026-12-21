using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record OperatorProposal(Guid OperationId, Guid Target, Guid Version, string Action,
    string[] Grants, string[] ProductScopes, string Reason);
internal sealed record OperatorDecision(Guid OperationId, Guid ProposalId, string Decision, string Reason);

internal static class OperatorManagement
{
    internal static readonly string[] CoreGrants =
    [
        "operators.read", "operators.invite", "operators.manage", "operators.recover", "roles.read", "roles.propose", "roles.approve",
        "users.read", "users.disable", "users.enable", "users.close", "users.withdraw-contact-verification",
        "audit.read", "audit.export", "settings.read", "settings.manage", "applications.read", "applications.manage",
        "applications.validate", "applications.approve", "applications.publish", "applications.emergency",
        "policies.read", "policies.propose", "policies.approve",
        "keys.read", "keys.manage", "events.read", "events.manage", "sessions.read", "sessions.revoke",
        "cases.read", "cases.claim", "cases.propose", "cases.decide", "cases.activate", "cases.evidence", "cases.attest"
    ];

    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/operator-receipts/{operationId:guid}", OperatorReceipt.FindAsync).RequireGrant("operators.read");
        api.MapGet("/operators", ListAsync).RequireGrant("operators.read");
        api.MapGet("/roles", RolesAsync).RequireGrant("roles.read");
        api.MapPost("/grant-proposals", ProposeAsync).RequireGrant("roles.propose");
        api.MapPost("/grant-proposals/{id:guid}/decisions", DecideAsync).RequireGrant("roles.approve");
    }

    private static async Task<IResult> ListAsync(NpgsqlDataSource db, Guid? cursor, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT id,name,version,state,protected,grants,product_scopes
            FROM admin.operator_account WHERE id>$1 ORDER BY id LIMIT 51
            """);
        cmd.Parameters.AddWithValue(cursor ?? Guid.Empty);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        Guid? next = null;
        while (await reader.ReadAsync(ct))
        {
            if (items.Count == 50)
            {
                return Results.Ok(new { items, next });
            }
            next = reader.GetGuid(0);
            items.Add(new
            {
                id = next,
                name = reader.GetString(1),
                version = reader.GetGuid(2),
                state = reader.GetString(3),
                protectedOperator = reader.GetBoolean(4),
                grants = reader.GetFieldValue<string[]>(5),
                productScopes = reader.GetFieldValue<string[]>(6)
            });
        }
        return Results.Ok(new { items, next = (Guid?)null });
    }

    private static async Task<IResult> RolesAsync(NpgsqlDataSource db, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT p.id,p.target,p.target_version,p.proposer,p.action,p.grants,p.product_scopes,p.reason,
                o.name,a.name,o.grants,o.product_scopes,
                (SELECT count(*)::int FROM admin.operator_account WHERE state='active' AND '*'=ANY(product_scopes)
                AND ARRAY['operators.read','operators.recover','roles.read','roles.propose','roles.approve']::text[] <@ grants),
                (a.state<>'active' OR a.version<>p.proposer_version OR NOT ('roles.propose'=ANY(a.grants))
                    OR o.version<>p.target_version) AS stale
            FROM admin.operator_proposal p JOIN admin.operator_account o ON o.id=p.target
                JOIN admin.operator_account a ON a.id=p.proposer
            WHERE p.decision IS NULL ORDER BY stale,p.recorded,p.id LIMIT 50
            """);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        while (await reader.ReadAsync(ct))
        {
            items.Add(new
            {
                id = reader.GetGuid(0),
                target = reader.GetGuid(1),
                targetVersion = reader.GetGuid(2),
                proposer = reader.GetGuid(3),
                action = reader.GetString(4),
                grants = reader.GetFieldValue<string[]>(5),
                productScopes = reader.GetFieldValue<string[]>(6),
                reason = reader.GetString(7),
                targetName = reader.GetString(8),
                proposerName = reader.GetString(9),
                previousGrants = reader.GetFieldValue<string[]>(10),
                previousScopes = reader.GetFieldValue<string[]>(11),
                administrators = reader.GetInt32(12),
                stale = reader.GetBoolean(13)
            });
        }
        return Results.Ok(new { items, catalog = CoreGrants });
    }

    internal static string Intent(OperatorProposal input) =>
        $"{input.Target:D}|{input.Version:D}|{input.Action}|{string.Join(',', input.Grants)}|"
        + $"{string.Join(',', input.ProductScopes)}|{input.Reason}";

    private static async Task<IResult> ProposeAsync(
        OperatorProposal input, NpgsqlDataSource db, OperatorContext actor, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("operators.read") || !actor.Grants.Contains("roles.read")
            || input.Action != "grants" && !actor.Grants.Contains("operators.manage")
            || input.OperationId == Guid.Empty || input.Target == actor.Id
            || input.Action is not ("grants" or "suspend" or "reinstate" or "retire")
            || !OperatorContext.ValidReason(input.Reason)
            || input.Grants.Length > 100 || input.ProductScopes.Length > 20
            || input.ProductScopes.Distinct().Count() != input.ProductScopes.Length
            || input.Grants.Any(g => !CoreGrants.Contains(g)) || input.Grants.Distinct().Count() != input.Grants.Length
            || input.ProductScopes.Any(s => s.Length is < 1 or > 64 || s.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '*')))
            || input.ProductScopes.Contains("*") && input.ProductScopes.Length != 1)
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await LockGovernanceAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, "roles.propose", ct))
        {
            return Results.StatusCode(403);
        }
        var intent = Intent(input);
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "roles.propose", intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(conn, "roles.propose", input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.operator_proposal(id,target,proposer,proposer_version,target_version,action,grants,product_scopes,reason)
            SELECT $1,id,$2,$3,version,$4,$5,$6,$7 FROM admin.operator_account WHERE id=$8 AND version=$9
            ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(input.Action);
        cmd.Parameters.AddWithValue(input.Grants);
        cmd.Parameters.AddWithValue(input.ProductScopes);
        cmd.Parameters.AddWithValue(input.Reason);
        cmd.Parameters.AddWithValue(input.Target);
        cmd.Parameters.AddWithValue(input.Version);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator.propose",
            $"{input.Target:D} · {input.OperationId:D} · {input.Reason.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<IResult> DecideAsync(
        Guid id, OperatorDecision input, NpgsqlDataSource db, OperatorContext actor, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("roles.read") || input.ProposalId != id || input.OperationId == Guid.Empty
            || input.Decision is not ("approved" or "rejected") || !OperatorContext.ValidReason(input.Reason))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await LockGovernanceAsync(conn, ct);
        if (!await actor.LockGrantAsync(conn, "roles.approve", ct))
        {
            return Results.StatusCode(403);
        }
        var intent = $"{id:D}|{input.Decision}|{input.Reason}";
        var prior = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "roles.approve", intent, ct);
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
            UPDATE admin.operator_proposal p SET reviewer=$1,decided=now(),decision=$2
            WHERE id=$3 AND proposer<>$1 AND target<>$1 AND decision IS NULL
              AND ($2='rejected' OR EXISTS (SELECT 1 FROM admin.operator_account o WHERE o.id=p.proposer AND o.state='active'
                AND o.version=p.proposer_version AND 'roles.propose'=ANY(o.grants)))
            RETURNING target
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(input.Decision);
        cmd.Parameters.AddWithValue(id);
        if (await cmd.ExecuteScalarAsync(ct) is not Guid target
            || input.Decision == "approved" && !await ApplyAsync(conn, id, target, ct))
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "operator." + input.Decision,
            $"{id:D} · {input.OperationId:D} · {input.Reason.Trim()}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<bool> ApplyAsync(NpgsqlConnection conn, Guid proposal, Guid target, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE admin.operator_account o SET version=gen_random_uuid(),
                state=CASE p.action WHEN 'suspend' THEN 'suspended' WHEN 'reinstate' THEN 'active'
                      WHEN 'retire' THEN 'retired' ELSE o.state END,
                grants=CASE WHEN p.action='grants' THEN p.grants ELSE o.grants END,
                product_scopes=CASE WHEN p.action='grants' THEN p.product_scopes ELSE o.product_scopes END
            FROM admin.operator_proposal p WHERE p.id=$1 AND o.id=p.target AND o.version=p.target_version
                AND o.state NOT IN ('retired','invited','recovery_pending')
                AND (NOT o.protected OR p.action='reinstate')
            """;
        cmd.Parameters.AddWithValue(proposal);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return false;
        }
        cmd.CommandText = """
            SELECT count(*) FROM admin.operator_account WHERE state='active' AND '*'=ANY(product_scopes)
                AND ARRAY['operators.read','operators.recover','roles.read','roles.propose','roles.approve']::text[] <@ grants
            """;
        cmd.Parameters.Clear();
        if (await cmd.ExecuteScalarAsync(ct) is not long count || count < 2)
        {
            return false;
        }
        cmd.CommandText = "UPDATE admin.session SET revoked=now() WHERE operator_id=$1 AND revoked IS NULL";
        cmd.Parameters.AddWithValue(target);
        await cmd.ExecuteNonQueryAsync(ct);
        return true;
    }

    internal static async Task LockGovernanceAsync(NpgsqlConnection conn, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT pg_advisory_xact_lock(hashtextextended('identity.operator.governance',0))";
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
