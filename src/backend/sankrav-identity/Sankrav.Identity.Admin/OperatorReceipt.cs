using Npgsql;

namespace Sankrav.Identity.Admin;

internal static class OperatorReceipt
{
    internal static async Task<IResult?> ReserveAsync(
        NpgsqlConnection connection, OperatorContext actor, Guid operationId, string route, string intent, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.operator_command_receipt(actor,operation_id,request_hash) VALUES ($1,$2,$3)
            ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(operationId);
        cmd.Parameters.AddWithValue(OperatorContext.IntentHash(route + "|" + intent));
        if (await cmd.ExecuteNonQueryAsync(ct) == 1)
        {
            return null;
        }
        cmd.CommandText = "SELECT 1 FROM admin.operator_command_receipt WHERE actor=$1 AND operation_id=$2 AND request_hash=$3";
        return await cmd.ExecuteScalarAsync(ct) is not null
            ? Results.Ok(new { operationId })
            : Results.Conflict();
    }

    internal static async Task<IResult> FindAsync(
        Guid operationId, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT 1 FROM admin.operator_command_receipt WHERE actor=$1 AND operation_id=$2
            """);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(operationId);
        return await cmd.ExecuteScalarAsync(ct) is not null ? Results.Ok(new { operationId }) : Results.NotFound();
    }
}
