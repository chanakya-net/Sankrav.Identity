using System.Globalization;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal static class OperatorAudit
{
    internal static void Map(RouteGroupBuilder api) => api.MapGet("/audit", ListAsync).RequireGrant("audit.read");

    internal static async Task WriteAsync(NpgsqlConnection connection, string name, string action, string detail, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        // Hold until commit. No earlier position can become visible after an export has frozen its upper bound.
        cmd.CommandText = """
            WITH barrier AS MATERIALIZED (SELECT pg_advisory_xact_lock(7412631085432))
            INSERT INTO admin.audit(operator_name,action,detail,actor_id,outcome)
            SELECT $1,$2,$3,(SELECT id FROM admin.operator_account WHERE name=$1),
                    CASE WHEN $3='Rejected' THEN 'denied' ELSE 'recorded' END FROM barrier
            """;
        cmd.Parameters.AddWithValue(name);
        cmd.Parameters.AddWithValue(action);
        cmd.Parameters.AddWithValue(detail);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<IResult> ListAsync(
        string? cursor, NpgsqlDataSource database, OperatorContext actor, CancellationToken ct)
    {
        if (!actor.Global)
        {
            return Results.StatusCode(403);
        }
        var after = long.MaxValue;
        if (cursor is not null && !long.TryParse(cursor, NumberStyles.None, CultureInfo.InvariantCulture, out after))
        {
            return Results.BadRequest();
        }
        await using var conn = await database.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, "audit.read", ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT position,id,operator_name,action,CASE WHEN outcome='denied' THEN 'Rejected' ELSE outcome END,recorded
            FROM admin.audit
            WHERE position<$1 ORDER BY position DESC LIMIT 51
            """;
        cmd.Parameters.AddWithValue(after);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        string? next = null;
        while (await reader.ReadAsync(ct))
        {
            if (items.Count == 50)
            {
                next = after.ToString(CultureInfo.InvariantCulture);
                break;
            }
            after = reader.GetInt64(0);
            items.Add(new
            {
                id = reader.GetGuid(1),
                title = reader.GetString(3),
                value = reader.GetString(2),
                status = reader.GetDateTime(5).ToString("u", CultureInfo.InvariantCulture),
                detail = reader.GetString(4)
            });
        }
        await reader.CloseAsync();
        await WriteAsync(conn, actor.Name, "audit.read", $"Returned {items.Count}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { items, next });
    }
}
