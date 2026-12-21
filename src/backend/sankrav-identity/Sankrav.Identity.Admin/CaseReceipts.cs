using System.Security.Cryptography;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal static class CaseReceipts
{
    internal static async Task<IResult?> LockAndReadAsync(
        NpgsqlConnection connection, Guid actor, Guid operationId, string intent, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT pg_advisory_xact_lock(hashtextextended($1::text,0))";
        cmd.Parameters.AddWithValue(operationId);
        await cmd.ExecuteScalarAsync(ct);
        cmd.CommandText = """
            SELECT operator_id,case_id,intent_hash,result_version FROM identity_case_operations WHERE operation_id=$1
            """;
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }
        if (reader.GetGuid(0) != actor)
        {
            return Results.NotFound();
        }
        if (!CryptographicOperations.FixedTimeEquals(reader.GetFieldValue<byte[]>(2), OperatorContext.IntentHash(intent)))
        {
            return Results.Conflict();
        }
        return Results.Ok(new { id = reader.GetGuid(1), version = reader.GetInt64(3) });
    }

    internal static async Task RecordAsync(
        NpgsqlConnection connection, Guid actor, Guid caseId, CaseChange change, string intent, CancellationToken ct) =>
        await RecordVersionAsync(connection, actor, caseId, (change.OperationId, change.Version + 1), intent, ct);

    internal static async Task RecordVersionAsync(
        NpgsqlConnection connection, Guid actor, Guid caseId, (Guid OperationId, long Version) change, string intent, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO identity_case_operations(operation_id,operator_id,case_id,intent_hash,result_version)
            VALUES ($1,$2,$3,$4,$5)
            """;
        cmd.Parameters.AddWithValue(change.OperationId);
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(caseId);
        cmd.Parameters.AddWithValue(OperatorContext.IntentHash(intent));
        cmd.Parameters.AddWithValue(change.Version);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
