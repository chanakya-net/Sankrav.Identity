using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Admin;

internal static class ServerDecisions
{
    private const string Grant = "applications.approve";

    internal static void Map(RouteGroupBuilder api)
    {
        api.MapPost("/servers/{id:guid}/decision", SubmitAsync).RequireGrant(Grant);
        api.MapGet("/servers/decisions/{operation:guid}", StatusAsync).RequireGrant(Grant);
    }

    private static async Task<IResult> StatusAsync(
        Guid operation, OperatorContext actor, SetupQueries queries, NpgsqlDataSource source, CancellationToken ct)
    {
        await using var conn = await source.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!actor.Global || !actor.Grants.Contains("applications.read") || !await actor.LockGrantAsync(conn, Grant, ct))
        {
            return Results.StatusCode(403);
        }
        const string sql = """
            SELECT CASE WHEN completed_at IS NULL THEN 'pending' WHEN failure IS NOT NULL THEN 'failed'
              WHEN approve THEN 'approved' ELSE 'declined' END,failure
            FROM admin.server_review v JOIN admin.server_request r ON r.id=v.request_id
            WHERE v.id=$1 AND reviewer=$2 AND environment=$3
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(operation);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(queries.EnvironmentName);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? Results.Ok(new { status = reader.GetString(0), error = reader.IsDBNull(1) ? null : reader.GetString(1) })
            : Results.NotFound();
    }

    private static async Task<IResult> SubmitAsync(
        Guid id, ServerVerdict input, OperatorContext actor, SetupQueries queries, NpgsqlDataSource source, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("applications.read"))
        {
            return Results.StatusCode(403);
        }
        if (!input.Valid())
        {
            return Results.BadRequest();
        }
        await using var conn = await source.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, Grant, ct))
        {
            return Results.StatusCode(403);
        }
        var intent = input.Intent(id);
        var replay = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "server-review", intent, ct);
        if (replay != null)
        {
            return replay;
        }
        if (!await actor.LockProofAsync(conn, Grant, input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var guard = new NpgsqlCommand("SELECT pg_advisory_xact_lock(501648983)", conn);
        await guard.ExecuteNonQueryAsync(ct);
        var invalid = await LockAndCheckAsync(conn, id, input, actor.Id, queries.EnvironmentName, ct);
        if (invalid != null)
        {
            return invalid;
        }
        const string sql = """
            INSERT INTO admin.server_review(id,request_id,reviewer,reviewer_version,session_id,approve,evidence,
                public_ips,private_ips,origin_ips)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        foreach (var value in new object[] { input.OperationId, id, actor.Id, actor.Version, actor.SessionId,
            input.Action == "approve", input.Evidence, input.PublicAddresses, input.ApprovedAddresses, input.OriginIps })
        {
            cmd.Parameters.AddWithValue(value);
        }
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "servers." + input.Action, $"{id:D} {input.OperationId:D}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static async Task<IResult?> LockAndCheckAsync(
        NpgsqlConnection conn, Guid id, ServerVerdict input, Guid reviewer, string environment, CancellationToken ct)
    {
        const string sql = """
            SELECT actor, coalesce(check_result='ready' AND checked_at>clock_timestamp()-interval '90 seconds'
                AND seen_at>clock_timestamp()-interval '5 minutes' AND certificate_expiry>clock_timestamp()
                AND public_ips=$3 AND private_ips=$4 AND origin_ips=$5,false)
            FROM admin.server_request WHERE id=$1 AND environment=$2 AND approved IS NULL AND withdrawn_at IS NULL
              AND requested_at>clock_timestamp()-interval '24 hours' FOR UPDATE
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(environment);
        cmd.Parameters.AddWithValue(input.PublicAddresses);
        cmd.Parameters.AddWithValue(input.ApprovedAddresses);
        cmd.Parameters.AddWithValue(input.OriginIps);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return Results.Conflict();
        }
        if (reader.GetGuid(0) == reviewer)
        {
            return Results.StatusCode(403);
        }
        return input.Action == "approve" && !reader.GetBoolean(1) ? Results.Conflict() : null;
    }
}
