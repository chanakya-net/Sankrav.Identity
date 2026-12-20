using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record PlatformChange(
    Guid OperationId, string Id, string Action, string Reason, string Version)
{
    public long? From { get; init; }
    public long? To { get; init; }
    public string? Replacement { get; init; }
    public string? PublicJwk { get; init; }
}

internal static class WorkspaceEndpoints
{
    internal static void Map(RouteGroupBuilder api)
    {
        foreach (var area in new[] { "applications", "settings", "keys", "events" })
        {
            api.MapGet("/" + area, (NpgsqlDataSource db, CancellationToken ct) =>
                WorkspaceQueries.ReadAsync(db, area, ct)).RequireGrant(area + ".read");
            api.MapPost("/" + area, (PlatformChange command, OperatorContext actor,
                NpgsqlDataSource db, TimeProvider clock, CancellationToken ct) =>
                ApplyAsync(area, command, actor, db, clock, ct)).RequireGrant(area + ".manage");
        }
    }

    private static async Task<IResult> ApplyAsync(
        string area,
        PlatformChange command,
        OperatorContext actor,
        NpgsqlDataSource db,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!Valid(command) || !actor.Grants.Contains(area + ".read", StringComparer.Ordinal))
        {
            return Results.BadRequest();
        }

        await using var connection = await db.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        await using var guard = connection.CreateCommand();
        guard.CommandText = """
            SELECT 1 FROM admin.session
            WHERE id=$1 AND operator_name=$2 AND revoked IS NULL AND created > now() - interval '5 minutes'
            FOR UPDATE
            """;
        guard.Parameters.AddWithValue(actor.SessionId);
        guard.Parameters.AddWithValue(actor.Name);
        if (await guard.ExecuteScalarAsync(ct) is null)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var prior = await ReserveAsync(connection, area, command, actor.Name, ct);
        if (prior is not null)
        {
            return prior;
        }

        var now = clock.GetUtcNow();
        var change = new PlatformWrite(connection, command, actor.Name, now);
        var ok = area switch
        {
            "applications" => await change.SetClientAsync(ct),
            "settings" => await change.SetSwitchAsync(ct),
            "events" => await change.DeliveryAsync(ct),
            "keys" => await new KeyChanges(connection, transaction, command, actor.Name, now).ApplyAsync(ct),
            _ => false,
        };
        if (!ok)
        {
            return Results.Conflict();
        }

        var detail = $"{command.Id} {command.Reason.Trim()}";
        if (command.Action == "replay")
        {
            detail += $" [{command.From}-{command.To}]";
        }
        await OperatorAudit.WriteAsync(connection, actor.Name, $"{area}.{command.Action}", detail, ct);
        await transaction.CommitAsync(ct);
        return Results.Ok(new { command.OperationId });
    }

    private static bool Valid(PlatformChange command) =>
        command.OperationId != Guid.Empty
        && !string.IsNullOrWhiteSpace(command.Id)
        && command.Id.Length <= 160
        && !command.Id.Any(char.IsControl)
        && command.Reason?.Trim().Length is >= 4 and <= 120
        && !command.Reason.Any(char.IsControl)
        && command.Version is { Length: > 0 and <= 64 }
        && command.Action is { Length: > 0 and <= 30 };

    private static async Task<IResult?> ReserveAsync(
        NpgsqlConnection connection,
        string area,
        PlatformChange command,
        string actor,
        CancellationToken ct)
    {
        var hash = SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { area, command }));
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO admin.platform_operation (id,operator_name,request_hash)
            VALUES ($1,$2,$3) ON CONFLICT DO NOTHING
            """;
        insert.Parameters.AddWithValue(command.OperationId);
        insert.Parameters.AddWithValue(actor);
        insert.Parameters.AddWithValue(hash);
        if (await insert.ExecuteNonQueryAsync(ct) == 1)
        {
            return null;
        }
        insert.CommandText = "SELECT 1 FROM admin.platform_operation WHERE id=$1 AND operator_name=$2 AND request_hash=$3";
        return await insert.ExecuteScalarAsync(ct) is null ? Results.Conflict() : Results.Ok(new { command.OperationId });
    }
}
