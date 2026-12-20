using Microsoft.AspNetCore.DataProtection;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record EvidenceRequest(Guid Reference, long Version, Guid OperationId);

internal static class CaseEvidence
{
    internal static void Map(RouteGroupBuilder api) =>
        api.MapPost("/cases/{id:guid}/evidence-access", ReadAsync).RequireGrant("cases.evidence");

    private static async Task<IResult> ReadAsync(
        Guid id, EvidenceRequest request, OperatorContext actor, NpgsqlDataSource db,
        IDataProtectionProvider protection, CancellationToken ct)
    {
        if (!actor.Global || request.OperationId == Guid.Empty || !actor.Grants.Contains("cases.read", StringComparer.Ordinal))
        {
            return Results.StatusCode(403);
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var intent = $"case:{id:D}:evidence:{request.Version}:{request.Reference:D}";
        if (!await actor.LockProofAsync(connection, "cases.evidence", request.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM identity_cases WHERE id=$1 AND version=$2 AND assigned_to=$3
              AND state IN ('pending','review','blocked') FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(request.Version);
        cmd.Parameters.AddWithValue(actor.Id);
        if (await cmd.ExecuteScalarAsync(ct) is null)
        {
            return Results.NotFound();
        }
        cmd.CommandText = """
            INSERT INTO identity_case_access(case_id,reference,operator_id,recorded)
            SELECT case_id,reference,$3,now() FROM identity_case_evidence
            WHERE case_id=$1 AND reference=$4 RETURNING reference
            """;
        cmd.Parameters.AddWithValue(request.Reference);
        if (await cmd.ExecuteScalarAsync(ct) is not Guid reference)
        {
            return Results.NotFound();
        }
        await tx.CommitAsync(ct);
        var protector = protection.CreateProtector("case-evidence-access-v1").ToTimeLimitedDataProtector();
        var accessRef = protector.Protect($"{id:D}:{request.Version}:{actor.Id:D}:{actor.Version:D}:{reference:D}",
            TimeSpan.FromMinutes(5));
        return Results.Ok(new { accessRef, validForSeconds = 300 });
    }
}
