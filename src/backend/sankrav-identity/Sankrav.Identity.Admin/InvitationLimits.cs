using System.Globalization;
using Npgsql;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Admin;

internal sealed record InvitationLimitChange(Guid OperationId, string Id, string Version, int InvitationDays, string Reason)
{
    internal string Intent => OperatorContext.CommandIntent(
        "applications", Id, "invitation-limit", Reason, Version, InvitationDays.ToString(CultureInfo.InvariantCulture));
}

internal static class InvitationLimits
{
    private const string Grant = "applications.manage";
    private const string Action = "applications.invitation-limit";

    internal static async Task<IResult> ChangeAsync(
        InvitationLimitChange change, OperatorContext actor, NpgsqlDataSource db, TimeProvider clock, CancellationToken ct)
    {
        if (change.OperationId == Guid.Empty || change.Id is not { Length: > 0 and <= 128 }
            || change.Version is not { Length: > 0 and <= 64 } || !OperatorContext.ValidReason(change.Reason)
            || change.InvitationDays is < 1 or > ClientRegistration.MaxInvitationDays)
        {
            return Results.BadRequest(new { code = "invalid_invitation_limit", maximumDays = ClientRegistration.MaxInvitationDays });
        }

        await using var connection = await db.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(connection, Grant, ct))
        {
            return Results.StatusCode(403);
        }

        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT invitation_days FROM public.identity_client_registrations
            WHERE client_id=$1 AND ($2 OR product=ANY($3)) FOR UPDATE
            """;
        command.Parameters.AddWithValue(change.Id);
        command.Parameters.AddWithValue(actor.Global);
        command.Parameters.AddWithValue(actor.ProductScopes);
        if (await command.ExecuteScalarAsync(ct) is not int previous)
        {
            return Results.StatusCode(403);
        }

        var intent = change.Intent;
        var prior = await OperatorReceipt.ReserveAsync(connection, actor, change.OperationId, Action, intent, ct);
        if (prior is not null)
        {
            return prior;
        }

        if (!await actor.LockProofAsync(connection, Grant, change.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }

        if (previous == change.InvitationDays)
        {
            return Results.BadRequest(new { code = "invitation_limit_unchanged" });
        }

        var now = clock.GetUtcNow();
        command.Parameters.Clear();
        command.CommandText = """
            UPDATE public.identity_client_registrations SET invitation_days=$1,updated_by=$2,updated_at_utc=$3
            WHERE client_id=$4 AND xmin::text=$5
            RETURNING pg_notify('identity_client_registry_changed',client_id)
            """;
        command.Parameters.AddWithValue(change.InvitationDays);
        command.Parameters.AddWithValue(actor.Name);
        command.Parameters.AddWithValue(now);
        command.Parameters.AddWithValue(change.Id);
        command.Parameters.AddWithValue(change.Version);
        if (await command.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }

        var detail = $"{change.Id} {previous} -> {change.InvitationDays} days {change.Reason.Trim()}";
        await OperatorAudit.WriteAsync(connection, actor.Name, Action, detail, ct);
        await RecordAsync(connection, actor.Name, change, previous, now, ct);
        await transaction.CommitAsync(ct);
        return Results.Ok(new { change.OperationId });
    }

    private static async Task RecordAsync(
        NpgsqlConnection connection, string actor, InvitationLimitChange change, int previous, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.invitation_limit_history(client_id,operator_name,previous_days,new_days,reason,recorded)
            VALUES ($1,$2,$3,$4,$5,$6)
            """;
        cmd.Parameters.AddWithValue(change.Id);
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(previous);
        cmd.Parameters.AddWithValue(change.InvitationDays);
        cmd.Parameters.AddWithValue(change.Reason.Trim());
        cmd.Parameters.AddWithValue(now);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
