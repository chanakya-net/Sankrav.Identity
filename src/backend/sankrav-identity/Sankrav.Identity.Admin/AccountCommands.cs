using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Admin;

internal sealed record AccountChange(Guid Id, long Revision, Guid OperationId, string Action, string Reason, Guid? ContactId = null);

internal sealed class AccountCommands(
    NpgsqlDataSource database,
    OperatorContext actor,
    TimeProvider clock,
    IOptions<SessionsEventsOptions> settings)
{
    private const string Withdraw = "withdraw-contact-verification";
    private static readonly string[] Operations = ["disable", "enable", "close", Withdraw];

    internal static void Map(RouteGroupBuilder api)
    {
        foreach (var operation in Operations)
        {
            api.MapPost("/users/{id:guid}/" + operation,
                (Guid id, AccountChange input, AccountCommands service, CancellationToken ct) =>
                    service.ApplyAsync(id, operation, input, ct)).RequireGrant("users." + operation);
        }
        api.MapGet("/receipts/{operationId:guid}", (Guid operationId, AccountCommands service, CancellationToken ct) =>
            service.ReceiptAsync(operationId, ct)).RequireGrant("users.read");
    }

    private static bool Valid(Guid id, string action, AccountChange cmd) =>
        id != Guid.Empty && cmd.Id == id && cmd.OperationId != Guid.Empty && cmd.Revision > 0
        && cmd.Action == action && cmd.Reason?.Trim() is { Length: >= 4 and <= 120 }
        && !cmd.Reason.Any(char.IsControl) && !cmd.Reason.Contains('@', StringComparison.Ordinal)
        && !cmd.Reason.Contains("://", StringComparison.Ordinal)
        && (action == Withdraw ? cmd.ContactId.HasValue && cmd.ContactId != Guid.Empty : !cmd.ContactId.HasValue);

    private async Task<IResult> ApplyAsync(Guid id, string action, AccountChange input, CancellationToken ct)
    {
        if (!Valid(id, action, input))
        {
            return Results.BadRequest();
        }
        if (!actor.Grants.Contains("users.read", StringComparer.Ordinal))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        var fingerprint = SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(input));
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        // Serialize logout, repeated operation IDs, the closure switch and finally the provider subject.
        await using var guard = connection.CreateCommand();
        guard.CommandText = """
            SELECT 1 FROM admin.session
            WHERE id=$1 AND operator_name=$2 AND revoked IS NULL AND created>now()-interval '5 minutes' FOR UPDATE
            """;
        guard.Parameters.AddWithValue(actor.SessionId);
        guard.Parameters.AddWithValue(actor.Name);
        if (await guard.ExecuteScalarAsync(ct) is null)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        await using var reservation = connection.CreateCommand();
        reservation.CommandText = "SELECT pg_advisory_xact_lock(hashtextextended($1::text,0))";
        reservation.Parameters.AddWithValue(input.OperationId.ToString("D"));
        await reservation.ExecuteNonQueryAsync(ct);
        var prior = await ReadReceiptAsync(connection, input.OperationId, fingerprint, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (action == "close")
        {
            await using var gate = connection.CreateCommand();
            gate.CommandText = "SELECT enabled FROM identity_feature_switches WHERE name='closure_processing' FOR SHARE";
            if (await gate.ExecuteScalarAsync(ct) is not true)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }
        }
        await using var target = connection.CreateCommand();
        target.CommandText = "SELECT security_revision FROM public.\"AspNetUsers\" WHERE \"Id\"=$1 FOR UPDATE";
        target.Parameters.AddWithValue(id);
        if (await target.ExecuteScalarAsync(ct) is not long revision || revision != input.Revision
            || !await ChangeLockedAccountAsync(connection, input, ct))
        {
            return Results.Conflict();
        }
        var account = await AccountDirectory.GetAsync(connection, id, ct);
        await SaveReceiptAsync(connection, input.OperationId, fingerprint, account, ct);
        var detail = $"{id:D} · {input.OperationId:D} · {input.Reason.Trim()}";
        await OperatorAudit.WriteAsync(connection, actor.Name, action, detail, ct);
        var result = await ReadReceiptAsync(connection, input.OperationId, fingerprint, ct);
        await tx.CommitAsync(ct);
        return result ?? Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }

    private async Task<bool> ChangeLockedAccountAsync(NpgsqlConnection connection, AccountChange input, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var retention = settings.Value.TombstoneRetention;
        var name = actor.Name;
        var reason = input.OperationId.ToString("D");
        await using var cmd = connection.CreateCommand();
        if (input.ContactId is { } contact)
        {
            cmd.CommandText = CredentialWriter.OperatorWithdrawalSql;
            var outcome = LifecycleCommand.FormatOutcome("verification_withdrawn", reason, name);
            CredentialWriter.BindWithdrawal(cmd, input.Id, contact, outcome, now, retention);
        }
        else
        {
            var change = input.Action switch
            {
                "enable" => LifecycleCommand.Enable(input.Id, reason, name),
                "disable" => LifecycleCommand.Disable(input.Id, reason, name),
                "close" => LifecycleCommand.Close(input.Id, reason, name),
                _ => throw new InvalidOperationException("Invalid operation")
            };
            cmd.CommandText = CredentialWriter.SignOutEverywhereSql;
            LifecycleCommand.BindTransition(cmd, change with { ExpectedRevision = input.Revision }, now, retention);
        }
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }

    private async Task SaveReceiptAsync(
        NpgsqlConnection connection, Guid operationId, byte[] fingerprint, DirectoryAccount account, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.receipt(operation,operator_name,command_hash,account,deliveries)
            VALUES ($1,$2,$3,$4,ARRAY(SELECT id FROM identity_event_outbox WHERE actor=$5 AND xmin=pg_current_xact_id()::xid))
            """;
        cmd.Parameters.AddWithValue(operationId);
        cmd.Parameters.AddWithValue(actor.Name);
        cmd.Parameters.AddWithValue(fingerprint);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Jsonb, JsonSerializer.Serialize(account, JsonSerializerOptions.Web));
        cmd.Parameters.AddWithValue(account.Id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private async Task<IResult> ReceiptAsync(Guid operationId, CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        return await ReadReceiptAsync(connection, operationId, null, ct) ?? Results.NotFound();
    }

    private async Task<IResult?> ReadReceiptAsync(NpgsqlConnection connection, Guid operationId, byte[]? fingerprint, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT operator_name,command_hash,account,cardinality(deliveries),
                (SELECT count(*)::int FROM identity_event_outbox o WHERE o.id=ANY(r.deliveries) AND o.status='delivered')
            FROM admin.receipt r WHERE operation=$1
            """;
        cmd.Parameters.AddWithValue(operationId);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }
        if (reader.GetString(0) != actor.Name)
        {
            return Results.NotFound();
        }
        if (fingerprint is not null && !fingerprint.SequenceEqual(reader.GetFieldValue<byte[]>(1)))
        {
            return Results.Conflict();
        }
        var count = reader.GetInt32(3);
        var delivery = count == 0 ? "none" : reader.GetInt32(4) == count ? "acknowledged" : "pending";
        return Results.Ok(new { operationId, account = JsonSerializer.Deserialize<JsonElement>(reader.GetString(2)), delivery });
    }
}
