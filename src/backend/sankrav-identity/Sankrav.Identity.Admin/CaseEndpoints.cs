using Npgsql;
using NpgsqlTypes;

namespace Sankrav.Identity.Admin;

internal sealed record CaseChange(long Version, Guid OperationId, string Reason, string Recommendation = "reject", Guid? Target = null);

internal static class CaseEndpoints
{
    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/cases", ReadAsync).RequireGrant("cases.read");
        api.MapGet("/cases/{id:guid}", DetailAsync).RequireGrant("cases.read");
        CaseActivation.Map(api);
        CaseReopen.Map(api);
        RecoveryActivation.Map(api);
        CaseEvidence.Map(api);
        foreach (var action in new[] { "claim", "transfer", "proposals", "decisions" })
        {
            var grant = GrantFor(action);
            api.MapPost("/cases/{id:guid}/" + action,
                (Guid id, CaseChange change, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct) =>
                    ApplyAsync(id, new CaseMutation(action, change), actor, db, ct)).RequireGrant(grant);
        }
    }

    private static string GrantFor(string action) => action switch
    {
        "claim" or "transfer" => "cases.claim",
        "proposals" => "cases.propose",
        _ => "cases.decide",
    };

    private static async Task<IResult> ReadAsync(Guid? after, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global)
        {
            return Results.StatusCode(403);
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(connection, "cases.read", ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT c.id,c.kind,c.state,c.version,c.created_at,c.assigned_to,
                c.state IN ('pending','review','blocked') AND
                NOT EXISTS (SELECT 1 FROM admin.operator_account a WHERE a.id=c.assigned_to AND a.state='active'
                    AND 'cases.claim'=ANY(a.grants) AND '*'=ANY(a.product_scopes))
            FROM identity_cases c
            WHERE state NOT IN ('closed','withdrawn','rejected')
                AND ($1 IS NULL OR (created_at,id)>(SELECT created_at,id FROM identity_cases WHERE id=$1))
            ORDER BY created_at,id LIMIT 100
            """;
        cmd.Parameters.AddWithValue(NpgsqlDbType.Uuid, (object?)after ?? DBNull.Value);
        var cases = new List<object>();
        await using (var rows = await cmd.ExecuteReaderAsync(ct))
        {
            while (await rows.ReadAsync(ct))
            {
                cases.Add(new
                {
                    id = rows.GetGuid(0),
                    kind = rows.GetString(1),
                    state = rows.GetString(2),
                    version = rows.GetInt64(3),
                    createdAt = rows.GetDateTime(4),
                    assignedTo = rows.IsDBNull(5) ? (Guid?)null : rows.GetGuid(5),
                    claimable = rows.GetBoolean(6),
                });
            }
        }
        await tx.CommitAsync(ct);
        return Results.Ok(cases);
    }

    private static async Task<IResult> DetailAsync(Guid id, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global)
        {
            return Results.StatusCode(403);
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(connection, "cases.read", ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT jsonb_build_object('id',c.id,'version',c.version,'kind',c.kind,'state',c.state,
                'assignedTo',c.assigned_to,'createdAt',c.created_at,'claimable',
                c.state IN ('pending','review','blocked') AND
                NOT EXISTS (SELECT 1 FROM admin.operator_account a WHERE a.id=c.assigned_to AND a.state='active'
                    AND 'cases.claim'=ANY(a.grants) AND '*'=ANY(a.product_scopes)),
                'participated',EXISTS (SELECT FROM admin.case_custody_log l WHERE l.case_id=c.id AND l.actor_id=$2),
                'mayAttest',$3 AND c.assigned_to IS DISTINCT FROM $2
                    AND NOT EXISTS (SELECT FROM identity_case_proposals p WHERE p.case_id=c.id AND p.proposer=$2)
                    AND NOT EXISTS (SELECT FROM identity_case_decisions d WHERE d.case_id=c.id AND d.approver=$2),
                'authorizedUntil',(SELECT expires_at FROM identity_case_authorizations WHERE case_id=c.id AND version=c.version-1),
                'dependencies',
                COALESCE((SELECT jsonb_agg(jsonb_build_object('product',product,'status',status) ORDER BY product)
                    FROM identity_case_dependencies WHERE case_id=c.id),'[]'::jsonb),
                'proposals',COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY p.version)
                    FROM identity_case_proposals p WHERE p.case_id=c.id),'[]'::jsonb),
                'decisions',COALESCE((SELECT jsonb_agg(to_jsonb(d) ORDER BY d.version)
                    FROM identity_case_decisions d WHERE d.case_id=c.id),'[]'::jsonb),
                'assignments',COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.version)
                    FROM identity_case_assignments a WHERE a.case_id=c.id),'[]'::jsonb),
                'evidence',COALESCE((SELECT jsonb_agg(jsonb_build_object('category',category,'recorded',recorded,
                    'reference',CASE WHEN $3 THEN reference END))
                    FROM identity_case_evidence WHERE case_id=c.id),'[]'::jsonb),
                'notices',COALESCE((SELECT jsonb_agg(jsonb_build_object('attempts',attempt_count,'lastAttempt',last_attempt,
                    'destination',CASE WHEN $3 THEN destination END,'evidenceAt',evidence_at,'dueAt',due_at))
                    FROM identity_case_notices WHERE case_id=c.id AND version=c.version-1 AND c.state='approved'),'[]'::jsonb))
            FROM identity_cases c WHERE c.id=$1
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Grants.Contains("cases.attest"));
        var json = await cmd.ExecuteScalarAsync(ct) as string;
        await tx.CommitAsync(ct);
        return json is null ? Results.NotFound() : Results.Content(json, "application/json");
    }

    private sealed record CaseMutation(string Action, CaseChange Change);

    private static async Task<IResult> ApplyAsync(
        Guid id, CaseMutation mutation, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        var change = mutation.Change;
        if (!actor.Global || !actor.Grants.Contains("cases.read", StringComparer.Ordinal))
        {
            return Results.StatusCode(403);
        }
        if (change.Version < 1 || change.OperationId == Guid.Empty || !OperatorContext.ValidReason(change.Reason)
            || change.Recommendation is not ("approve" or "reject")
            || (mutation.Action == "transfer" && (change.Target is null || change.Target == Guid.Empty)))
        {
            return Results.BadRequest();
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var intent = $"case:{id:D}:{mutation.Action}:{change.Version}:{change.Reason.Trim()}:{change.Recommendation}";
        if (mutation.Action == "transfer")
        {
            intent += $":{change.Target:D}";
        }
        if (!await actor.LockGrantAsync(connection, GrantFor(mutation.Action), ct))
        {
            return Results.StatusCode(403);
        }
        var prior = await CaseReceipts.LockAndReadAsync(connection, actor.Id, change.OperationId, intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(connection, GrantFor(mutation.Action), change.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM identity_cases WHERE id=$1 AND version=$2
                AND state IN ('pending','review','blocked') FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(change.Version);
        if (await cmd.ExecuteScalarAsync(ct) is null)
        {
            return Results.Conflict();
        }
        if (mutation.Action is "proposals" or "decisions")
        {
            await using var priorActor = new NpgsqlCommand(
                "SELECT 1 FROM admin.case_custody_log WHERE case_id=$1 AND actor_id=$2", connection);
            priorActor.Parameters.AddWithValue(id);
            priorActor.Parameters.AddWithValue(actor.Id);
            if (await priorActor.ExecuteScalarAsync(ct) != null)
            {
                return Results.StatusCode(403);
            }
        }
        cmd.CommandText = mutation.Action switch
        {
            "claim" => ClaimSql,
            "transfer" => TransferSql,
            "proposals" => ProposeSql,
            _ => DecideSql,
        };
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(change.Recommendation);
        cmd.Parameters.AddWithValue(change.Reason.Trim());
        cmd.Parameters.AddWithValue(change.Target ?? actor.Id);
        if (await cmd.ExecuteScalarAsync(ct) is not true)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(connection, actor.Name, $"case_{mutation.Action}", id.ToString("D"), ct);
        await CaseReceipts.RecordAsync(connection, actor.Id, id, change, intent, ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { id, version = change.Version + 1 });
    }

    private const string ClaimSql = """
        WITH assignee AS MATERIALIZED (
            SELECT a.id,a.state,a.grants,a.product_scopes FROM identity_cases c
            JOIN admin.operator_account a ON a.id=c.assigned_to WHERE c.id=$1 FOR SHARE OF a
        ), changed AS (
            UPDATE identity_cases SET assigned_to=$3,version=version+1,updated_at=now()
            WHERE id=$1 AND version=$2 AND NOT EXISTS (
                SELECT 1 FROM assignee a WHERE a.state='active' AND 'cases.claim'=ANY(a.grants) AND '*'=ANY(a.product_scopes))
            RETURNING id,version
        ), history AS (
            INSERT INTO identity_case_assignments(case_id,version,operator_id,assigned_to,reason,recorded)
            SELECT id,version,$3,$3,$6,now() FROM changed RETURNING case_id
        ) SELECT EXISTS(SELECT 1 FROM history)
        """;

    private const string TransferSql = """
        WITH eligible AS MATERIALIZED (
            SELECT id FROM admin.operator_account WHERE id=$7 AND id<>$3 AND state='active'
              AND 'cases.claim'=ANY(grants) AND '*'=ANY(product_scopes) FOR SHARE
        ), changed AS (
            UPDATE identity_cases SET assigned_to=$7,version=version+1,updated_at=now()
            WHERE id=$1 AND version=$2 AND assigned_to=$3 AND EXISTS(SELECT 1 FROM eligible) RETURNING id,version
        ), history AS (
            INSERT INTO identity_case_assignments(case_id,version,operator_id,assigned_to,reason,recorded)
            SELECT id,version,$3,$7,$6,now() FROM changed RETURNING case_id
        ) SELECT EXISTS(SELECT 1 FROM history)
        """;

    private const string ProposeSql = """
        WITH changed AS (
            UPDATE identity_cases SET version=version+1,updated_at=now(),state='review'
            WHERE id=$1 AND version=$2 AND assigned_to=$3
              AND ($5='reject' OR (kind='closure'
                AND NOT EXISTS (SELECT 1 FROM identity_case_dependencies d WHERE d.case_id=$1 AND d.status<>'Ready')
                AND EXISTS (SELECT 1 FROM identity_case_evidence e WHERE e.case_id=$1 AND e.category='retention'))
                OR (kind='lost_factor' AND (SELECT count(*) FROM identity_case_evidence e
                    WHERE e.case_id=$1 AND e.category='identity')>=2))
            RETURNING id,version
        ), proposed AS (
            INSERT INTO identity_case_proposals(case_id,version,proposer,proposer_version,recommendation,recorded)
            SELECT id,version,$3,$4,$5,now() FROM changed RETURNING case_id
        ) SELECT EXISTS(SELECT 1 FROM proposed)
        """;

    private const string DecideSql = """
        WITH proposal AS MATERIALIZED (
            SELECT p.proposer,p.version FROM identity_case_proposals p
            JOIN admin.operator_account a ON a.id=p.proposer AND a.version=p.proposer_version
            WHERE p.case_id=$1 AND p.version=$2 AND p.proposer<>$3
                AND p.recommendation=$5 AND a.state='active' AND 'cases.propose'=ANY(a.grants)
                AND NOT EXISTS (SELECT 1 FROM identity_case_evidence e WHERE e.case_id=$1 AND e.recorded>p.recorded) FOR SHARE OF a
        ), recorded AS (
            INSERT INTO identity_case_decisions(case_id,version,proposer,approver,approver_version,decision,recorded)
            SELECT $1,version,proposer,$3,$4,$5,now() FROM proposal RETURNING case_id
        ), changed AS (
            UPDATE identity_cases SET version=version+1,updated_at=now(),state=CASE WHEN $5='approve' THEN 'approved' ELSE 'rejected' END
            WHERE id IN (SELECT case_id FROM recorded) RETURNING id,actor,kind
        ), notices AS (
            INSERT INTO identity_case_notices(case_id,version,destination,contact_revision,purpose)
            SELECT c.id,$2,x.id,x.revision,c.kind FROM changed c
            JOIN account_contact x ON x.actor=c.actor AND x.state='verified' AND x.purpose='login'
            WHERE $5='approve' RETURNING case_id
        ) SELECT EXISTS(SELECT 1 FROM changed)
        """;
}
