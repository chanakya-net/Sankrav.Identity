using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Admin;

internal static class RecoveryActivation
{
    internal static void Map(RouteGroupBuilder api) =>
        api.MapPost("/cases/{id:guid}/activate-recovery", ActivateAsync).RequireGrant("cases.activate");

    private static async Task<IResult> ActivateAsync(
        Guid id, CaseChange change, OperatorContext actor, NpgsqlDataSource database,
        IOptions<SessionsEventsOptions> options, CancellationToken ct)
    {
        if (!actor.Global || !OperatorContext.ValidReason(change.Reason) || change.OperationId == Guid.Empty
            || change.Recommendation != "approve")
        {
            return Results.StatusCode(403);
        }
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var intent = $"case:{id:D}:activate-recovery:{change.Version}:{change.Reason.Trim()}:approve";
        if (!await actor.LockGrantAsync(connection, "cases.activate", ct))
        {
            return Results.StatusCode(403);
        }
        var prior = await CaseReceipts.LockAndReadAsync(connection, actor.Id, change.OperationId, intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(connection, "cases.activate", change.OperationId, intent, ct)
            || !await RecoveryEnabledAsync(connection, ct))
        {
            return Results.StatusCode(403);
        }
        var target = await LockTargetAsync(connection, id, ct);
        if (target is null || !await CaseActivation.EligibleAsync(connection, id, change.Version, "lost_factor", ct))
        {
            return Results.Conflict();
        }
        var now = DateTimeOffset.UtcNow;
        await using var transition = connection.CreateCommand();
        transition.CommandText = CredentialWriter.SignOutEverywhereSql;
        var request = new RevisionTransitionWrite(target.Value, null, ["active"], null, true, false,
            "factor_recovery", LifecycleEventTypes.SecurityRevisionChanged, LifecycleEventTypes.RevocationPriority,
            "subject", "case", "recovery_activated");
        LifecycleCommand.BindTransition(transition, request, now, options.Value.TombstoneRetention);
        if (await transition.ExecuteScalarAsync(ct) is not long revision)
        {
            return Results.Conflict();
        }
        if (!await RetireFactorsAsync(connection, new RecoveryTarget(id, target.Value, revision), now, ct))
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(connection, actor.Name, "recovery.activation", id.ToString("D"), ct);
        await CaseReceipts.RecordAsync(connection, actor.Id, id, change, intent, ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { id, version = change.Version + 1 });
    }

    private static async Task<bool> RecoveryEnabledAsync(NpgsqlConnection connection, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT enabled FROM identity_feature_switches
            WHERE name IN ('recovery_activation','mfa_enrollment_available') ORDER BY name FOR SHARE
            """;
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var enabled = 0;
        while (await reader.ReadAsync(ct))
        {
            enabled += reader.GetBoolean(0) ? 1 : 0;
        }
        return enabled == 2;
    }

    private static async Task<Guid?> LockTargetAsync(NpgsqlConnection connection, Guid id, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT u."Id" FROM "AspNetUsers" u JOIN identity_cases c ON c.actor=u."Id"
            WHERE c.id=$1 AND c.kind='lost_factor' AND u.security_revision=c.security_revision
                AND u."Status"='active' AND u."TwoFactorEnabled" FOR UPDATE OF u
            """;
        cmd.Parameters.AddWithValue(id);
        return await cmd.ExecuteScalarAsync(ct) as Guid?;
    }

    private sealed record RecoveryTarget(Guid CaseId, Guid Actor, long Revision);

    private static async Task<bool> RetireFactorsAsync(
        NpgsqlConnection connection, RecoveryTarget target, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH retired AS (
                UPDATE account_factor SET state='revoked',revoked_at_utc=$4
                WHERE actor=$2 AND state='active' AND method='totp' RETURNING actor
            ), codes AS (
                UPDATE account_recovery_code SET consumed_at_utc=$4 WHERE actor=$2 AND consumed_at_utc IS NULL
            ), marker AS (
                INSERT INTO identity_mfa_recovery_requirements(actor,case_id,security_revision,activated_at)
                VALUES ($2,$1,$3,$4) RETURNING case_id
            )
            UPDATE identity_cases SET state='enrollment_required',version=version+1,updated_at=$4
            WHERE id IN (SELECT case_id FROM marker)
            """;
        cmd.Parameters.AddWithValue(target.CaseId);
        cmd.Parameters.AddWithValue(target.Actor);
        cmd.Parameters.AddWithValue(target.Revision);
        cmd.Parameters.AddWithValue(now);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }
}
