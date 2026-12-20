using System.Globalization;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal static class OperatorAudit
{
    internal static void Map(RouteGroupBuilder api) => api.MapGet("/audit", ListAsync).RequireGrant("audit.read");

    internal static async Task WriteAsync(NpgsqlConnection connection, string name, string action, string detail, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "INSERT INTO admin.audit(operator_name,action,detail) VALUES ($1,$2,$3)";
        cmd.Parameters.AddWithValue(name);
        cmd.Parameters.AddWithValue(action);
        cmd.Parameters.AddWithValue(detail);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<IResult> ListAsync(string? cursor, NpgsqlDataSource database, CancellationToken ct)
    {
        var after = long.MaxValue;
        if (cursor is not null && !long.TryParse(cursor, NumberStyles.None, CultureInfo.InvariantCulture, out after))
        {
            return Results.BadRequest();
        }
        await using var cmd = database.CreateCommand("""
            SELECT position,id,operator_name,action,detail,recorded FROM admin.audit
            WHERE position<$1 ORDER BY position DESC LIMIT 51
            """);
        cmd.Parameters.AddWithValue(after);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        while (await reader.ReadAsync(ct))
        {
            if (items.Count == 50)
            {
                return Results.Ok(new { items, next = after.ToString(CultureInfo.InvariantCulture) });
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
        return Results.Ok(new { items });
    }
}
