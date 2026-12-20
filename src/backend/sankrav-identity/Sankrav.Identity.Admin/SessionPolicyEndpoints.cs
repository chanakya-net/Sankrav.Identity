using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record SessionPolicyProposal(Guid OperationId, long BaseGeneration, int MaxAgeHours, string Reason);
internal sealed record SessionPolicyDecision(Guid OperationId, string Reason);

internal static class SessionPolicyEndpoints
{
    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/policies/effective", ListAsync).RequireGrant("policies.read");
        api.MapPost("/policy-drafts", ProposeAsync).RequireGrant("policies.propose");
        api.MapPost("/policy-drafts/{id:guid}/decisions", ApproveAsync).RequireGrant("policies.approve");
    }

    private static async Task<IResult> ListAsync(NpgsqlDataSource db, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT generation,max_age_hours FROM public.identity_session_lifetime_policy
            ORDER BY generation DESC LIMIT 1;
            SELECT d.id,d.base_generation,d.max_age_hours,d.reason,d.recorded_at,p.generation
            FROM public.identity_session_policy_drafts d
            LEFT JOIN public.identity_session_lifetime_policy p ON p.proposal_id=d.id
            ORDER BY d.recorded_at DESC,d.id LIMIT 50
            """);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return Results.StatusCode(503);
        }
        var generation = reader.GetInt64(0);
        var maxAgeHours = reader.GetInt32(1);
        await reader.NextResultAsync(ct);
        var items = new List<object>();
        while (await reader.ReadAsync(ct))
        {
            items.Add(new
            {
                id = reader.GetGuid(0),
                baseGeneration = reader.GetInt64(1),
                maxAgeHours = reader.GetInt32(2),
                reason = reader.GetString(3),
                recordedAt = reader.GetDateTime(4),
                published = !reader.IsDBNull(5),
            });
        }
        return Results.Ok(new { generation, maxAgeHours, min = 1, max = 2160, items });
    }

    private static async Task<IResult> ProposeAsync(SessionPolicyProposal proposal, OperatorContext actor,
        NpgsqlDataSource db, TimeProvider clock, CancellationToken ct)
    {
        if (proposal.OperationId == Guid.Empty || proposal.BaseGeneration < 1
            || proposal.MaxAgeHours is < 1 or > 2160 || !OperatorContext.ValidReason(proposal.Reason))
        {
            return Results.BadRequest();
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        if (!actor.Global || !await actor.LockGrantAsync(connection, "policies.propose", ct))
        {
            return Results.StatusCode(403);
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO public.identity_session_policy_drafts(id,base_generation,max_age_hours,proposer,reason,recorded_at,proposer_version)
            SELECT $1,$2,$3,$4,$5,$6,$7
            WHERE $2=(SELECT max(generation) FROM public.identity_session_lifetime_policy)
            ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(proposal.OperationId);
        cmd.Parameters.AddWithValue(proposal.BaseGeneration);
        cmd.Parameters.AddWithValue(proposal.MaxAgeHours);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(proposal.Reason.Trim());
        cmd.Parameters.AddWithValue(clock.GetUtcNow());
        cmd.Parameters.AddWithValue(actor.Version);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            cmd.CommandText = """
                SELECT 1 FROM public.identity_session_policy_drafts
                WHERE id=$1 AND base_generation=$2 AND max_age_hours=$3 AND proposer=$4 AND reason=$5 AND proposer_version=$7
                """;
            return await cmd.ExecuteScalarAsync(ct) is null
                ? Results.Conflict() : Results.Ok(new { id = proposal.OperationId });
        }
        await OperatorAudit.WriteAsync(connection, actor.Name, "policies.propose", proposal.OperationId.ToString("D"), ct);
        await transaction.CommitAsync(ct);
        return Results.Ok(new { id = proposal.OperationId });
    }

    private static async Task<IResult> ApproveAsync(Guid id, SessionPolicyDecision decision, OperatorContext actor,
        NpgsqlDataSource db, TimeProvider clock, CancellationToken ct)
    {
        if (decision.OperationId == Guid.Empty || !OperatorContext.ValidReason(decision.Reason))
        {
            return Results.BadRequest();
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        if (!actor.Global)
        {
            return Results.StatusCode(403);
        }
        var prior = await ReadApprovalReceiptAsync(connection, id, decision, actor, ct);
        if (prior.HasValue)
        {
            if (!await actor.LockGrantAsync(connection, "policies.approve", ct))
            {
                return Results.StatusCode(403);
            }
            return prior.Value ? Results.Ok(new { id }) : Results.Conflict();
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = LockApprovalActorsSql;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        if (await cmd.ExecuteScalarAsync(ct) is not long count || count != 2)
        {
            return Results.Conflict();
        }

        if (!await actor.LockProofAsync(connection, "policies.approve", decision.OperationId, $"{id:D}|{decision.Reason.Trim()}", ct))
        {
            return Results.StatusCode(403);
        }

        // One policy writer at a time; a proposal cannot activate against an obsolete generation.
        cmd.Parameters.Clear();
        cmd.CommandText = "SELECT pg_advisory_xact_lock(731842, 1)";
        await cmd.ExecuteNonQueryAsync(ct);
        cmd.CommandText = """
            WITH approved AS (
              UPDATE public.identity_session_policy_drafts d SET approval_operation=$1,approval_reason=$5,approver_version=$6
              WHERE d.id=$2 AND d.proposer<>$3 AND d.approval_operation IS NULL
                AND d.base_generation=(SELECT max(generation) FROM public.identity_session_lifetime_policy)
              RETURNING d.*
            )
            INSERT INTO public.identity_session_lifetime_policy
              (max_age_hours,effective_at,proposer,proposer_version,approver,approver_version,proposal_id)
            SELECT max_age_hours,GREATEST($4,(SELECT max(effective_at) FROM public.identity_session_lifetime_policy)),
              proposer,proposer_version,$3,$6,id FROM approved
            """;
        cmd.Parameters.AddWithValue(decision.OperationId);
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(clock.GetUtcNow());
        cmd.Parameters.AddWithValue(decision.Reason.Trim());
        cmd.Parameters.AddWithValue(actor.Version);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }

        await OperatorAudit.WriteAsync(connection, actor.Name, "policies.approve", $"{id:D} {decision.Reason.Trim()}", ct);
        await transaction.CommitAsync(ct);
        return Results.Ok(new { id });
    }
    private const string LockApprovalActorsSql = """
        SELECT count(*) FROM (
          SELECT o.id FROM admin.operator_account o
          JOIN public.identity_session_policy_drafts d ON d.id=$1
          WHERE d.proposer<>$2 AND o.state='active' AND '*'=ANY(o.product_scopes)
            AND ((o.id=d.proposer AND o.version=d.proposer_version AND 'policies.propose'=ANY(o.grants))
              OR (o.id=$2 AND o.version=$3 AND 'policies.approve'=ANY(o.grants)))
          ORDER BY o.id FOR SHARE OF o
        ) actors
        """;

    private static async Task<bool?> ReadApprovalReceiptAsync(
        NpgsqlConnection connection, Guid id, SessionPolicyDecision decision, OperatorContext actor, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT p.proposal_id=$1 AND p.approver=$2 AND d.approval_reason=$4
            FROM public.identity_session_policy_drafts d
            JOIN public.identity_session_lifetime_policy p ON p.proposal_id=d.id WHERE d.approval_operation=$3
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(decision.OperationId);
        cmd.Parameters.AddWithValue(decision.Reason.Trim());
        return await cmd.ExecuteScalarAsync(ct) as bool?;
    }
}
