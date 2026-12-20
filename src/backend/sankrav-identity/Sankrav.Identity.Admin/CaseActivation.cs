using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Admin;

internal static class CaseActivation
{
    internal static void Map(RouteGroupBuilder api) =>
        api.MapPost("/cases/{id:guid}/activate", ActivateAsync).RequireGrant("cases.activate");

    private static async Task<IResult> ActivateAsync(
        Guid id, CaseChange change, OperatorContext actor, NpgsqlDataSource db,
        IOptions<SessionsEventsOptions> options, CancellationToken ct)
    {
        if (!actor.Global || !OperatorContext.ValidReason(change.Reason) || change.OperationId == Guid.Empty)
        {
            return Results.StatusCode(403);
        }
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        var intent = $"case:{id:D}:activate:{change.Version}:{change.Reason.Trim()}:{change.Recommendation}";
        if (!await actor.LockGrantAsync(connection, "cases.activate", ct))
        {
            return Results.StatusCode(403);
        }
        var prior = await CaseReceipts.LockAndReadAsync(connection, actor.Id, change.OperationId, intent, ct);
        if (prior is not null)
        {
            return prior;
        }
        if (!await actor.LockProofAsync(connection, "cases.activate", change.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var gate = connection.CreateCommand();
        gate.CommandText = "SELECT enabled FROM identity_feature_switches WHERE name='closure_processing' FOR SHARE";
        if (await gate.ExecuteScalarAsync(ct) is not true)
        {
            return Results.StatusCode(403);
        }
        var target = await LockTargetAsync(connection, id, ct);
        if (target is null || !await EligibleAsync(connection, id, change.Version, "closure", ct))
        {
            return Results.Conflict();
        }
        await using var close = connection.CreateCommand();
        close.CommandText = CredentialWriter.SignOutEverywhereSql;
        var request = LifecycleCommand.Close(target.Value, id.ToString("D"), actor.Name);
        LifecycleCommand.BindTransition(close, request, DateTimeOffset.UtcNow, options.Value.TombstoneRetention);
        if (await close.ExecuteScalarAsync(ct) is null)
        {
            return Results.Conflict();
        }
        await using var complete = connection.CreateCommand();
        complete.CommandText = "UPDATE identity_cases SET state='closed',version=version+1,updated_at=now() WHERE id=$1";
        complete.Parameters.AddWithValue(id);
        await complete.ExecuteNonQueryAsync(ct);
        await OperatorAudit.WriteAsync(connection, actor.Name, "case_activation", id.ToString("D"), ct);
        await CaseReceipts.RecordAsync(connection, actor.Id, id, change, intent, ct);
        await transaction.CommitAsync(ct);
        return Results.Ok(new { id, version = change.Version + 1 });
    }

    private static async Task<Guid?> LockTargetAsync(NpgsqlConnection connection, Guid id, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT u."Id" FROM "AspNetUsers" u JOIN identity_cases c ON c.actor=u."Id"
            WHERE c.id=$1 AND c.kind='closure' AND u.security_revision=c.security_revision
                AND u."Status" IN ('active','disabled') FOR UPDATE OF u
            """;
        cmd.Parameters.AddWithValue(id);
        return await cmd.ExecuteScalarAsync(ct) as Guid?;
    }

    internal static async Task<bool> EligibleAsync(
        NpgsqlConnection connection, Guid id, long version, string kind, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM identity_cases WHERE id=$1 AND version=$2 AND state='approved' AND kind=$3 FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(version);
        cmd.Parameters.AddWithValue(kind);
        if (await cmd.ExecuteScalarAsync(ct) is null)
        {
            return false;
        }
        cmd.CommandText = """
            SELECT 1 FROM identity_cases c
            JOIN identity_case_proposals p ON p.case_id=c.id AND p.version=c.version-1
            JOIN identity_case_decisions d ON d.case_id=p.case_id AND d.version=p.version
            JOIN admin.operator_account proposer ON proposer.id=p.proposer AND proposer.version=p.proposer_version
            JOIN admin.operator_account approver ON approver.id=d.approver AND approver.version=d.approver_version
            JOIN identity_case_authorizations a ON a.case_id=c.id AND a.version=p.version
            JOIN identity_case_evidence e ON e.case_id=c.id AND e.reference=a.evidence_ref
                AND e.category=CASE WHEN $3='closure' THEN 'retention' ELSE 'identity' END
            WHERE c.id=$1 AND c.version=$2 AND c.state='approved' AND c.kind=$3
                AND d.decision='approve' AND p.recommendation='approve'
                AND proposer.state='active' AND approver.state='active'
                AND 'cases.propose'=ANY(proposer.grants) AND 'cases.decide'=ANY(approver.grants)
                AND a.authorized_at<=now() AND a.expires_at>now()
                AND '*'=ANY(proposer.product_scopes) AND '*'=ANY(approver.product_scopes)
                AND NOT EXISTS (SELECT 1 FROM identity_case_evidence x WHERE x.case_id=c.id AND x.recorded>p.recorded)
                AND ($3='closure' OR (SELECT count(*) FROM identity_case_evidence x
                    WHERE x.case_id=c.id AND x.category='identity')>=2)
                AND NOT EXISTS (
                    SELECT 1 FROM identity_case_dependencies x WHERE x.case_id=c.id AND x.status<>'Ready')
                AND ($3<>'closure' OR NOT EXISTS (
                    SELECT 1 FROM identity_product_links l WHERE l.actor=c.actor
                    AND (l.state='active' OR l.protected_history)
                    AND NOT EXISTS (SELECT 1 FROM identity_case_dependencies x WHERE x.case_id=c.id AND x.product=l.product)))
                AND ($3<>'closure' OR NOT EXISTS (
                    SELECT 1 FROM identity_session_client_bindings b WHERE b.subject=c.actor
                    AND b.product<>'' AND b.revoked_at_utc IS NULL
                    AND NOT EXISTS (SELECT 1 FROM identity_case_dependencies x WHERE x.case_id=c.id AND x.product=b.product)))
                AND EXISTS (SELECT 1 FROM account_contact x WHERE x.actor=c.actor AND x.state='verified' AND x.purpose='login')
                AND NOT EXISTS (
                    SELECT 1 FROM account_contact x WHERE x.actor=c.actor AND x.state='verified' AND x.purpose='login'
                    AND NOT EXISTS (SELECT 1 FROM identity_case_notices n
                        WHERE n.case_id=c.id AND n.version=p.version AND n.destination=x.id AND n.contact_revision=x.revision
                            AND n.purpose=$3 AND n.evidence_ref IS NOT NULL AND n.evidence_at>=d.recorded
                            AND n.due_at<=now()))
            FOR SHARE OF proposer,approver
            """;
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }
}
