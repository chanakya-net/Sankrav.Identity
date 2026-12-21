using Npgsql;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Admin;

internal static class OperatorEnrollmentStore
{
    internal static async Task LockPrincipalsAsync(NpgsqlConnection conn, CancellationToken ct)
    {
        await OperatorManagement.LockGovernanceAsync(conn, ct);
        await using var cmd = new NpgsqlCommand("SELECT id FROM admin.operator_account ORDER BY id FOR UPDATE", conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private const string Invitation = """
        SELECT o.id,o.name,p.id,r.id FROM admin.operator_invitation i
        JOIN admin.operator_account o ON o.id=i.operator_id
        JOIN admin.operator_account p ON p.id=i.proposer AND p.version=i.proposer_version
        JOIN admin.operator_account r ON r.id=i.reviewer AND r.version=i.reviewer_version
        WHERE i.id=$1 AND i.cancelled IS NULL AND i.expires>clock_timestamp() AND i.reviewed IS NOT NULL
          AND p.id<>r.id AND o.state='invited' AND p.state='active' AND r.state='active'
          AND 'operators.invite'=ANY(p.grants) AND 'roles.approve'=ANY(r.grants)
          AND '*'=ANY(p.product_scopes) AND '*'=ANY(r.product_scopes)
          AND cardinality(o.grants)=0 AND cardinality(o.product_scopes)=0
        """;

    private const string Recovery = """
        SELECT t.id,t.name,p.id,r.id FROM admin.operator_recovery c
        JOIN admin.operator_account t ON t.id=c.target AND t.version=c.target_version
        JOIN admin.operator_account p ON p.id=c.proposer AND p.version=c.proposer_version
        JOIN admin.operator_account r ON r.id=c.reviewer AND r.version=c.reviewer_version
        WHERE c.id=$1 AND t.state='recovery_pending' AND p.state='active' AND r.state='active'
          AND c.reviewed>clock_timestamp()-interval '7 days' AND c.cancelled IS NULL AND c.activated IS NULL
          AND p.id<>r.id AND t.id<>p.id AND t.id<>r.id
          AND '*'=ANY(p.product_scopes) AND '*'=ANY(r.product_scopes)
          AND 'operators.recover'=ANY(p.grants) AND 'roles.approve'=ANY(r.grants)
          AND (SELECT count(*) FROM admin.operator_account WHERE state='active' AND '*'=ANY(product_scopes)
            AND ARRAY['operators.read','operators.recover','roles.read','roles.propose','roles.approve']::text[] <@ grants)>=2
          AND CASE WHEN $2 THEN c.notice_at IS NULL
            ELSE c.notice_ref IS NOT NULL AND c.notice_at<=clock_timestamp()-interval '24 hours' END
        """;

    internal static async Task<EnrollmentTarget?> EligibleAsync(
        NpgsqlConnection conn, Guid id, bool recovery, bool notice, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(recovery ? Recovery : Invitation, conn);
        cmd.Parameters.AddWithValue(id);
        if (recovery)
        {
            cmd.Parameters.AddWithValue(notice);
        }
        await using var row = await cmd.ExecuteReaderAsync(ct);
        return await row.ReadAsync(ct) ? new(row.GetGuid(0), row.GetString(1), row.GetGuid(2), row.GetGuid(3)) : null;
    }

    internal static async Task<bool> RecordNoticeAsync(NpgsqlConnection conn, Guid id, string reference, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            UPDATE admin.operator_recovery SET notice_ref=$2,notice_at=clock_timestamp()
            WHERE id=$1 AND notice_at IS NULL AND NOT EXISTS(SELECT FROM admin.operator_recovery WHERE notice_ref=$2)
            """, conn);
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(reference);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    internal static async Task IssueAsync(
        NpgsqlConnection conn, Guid id, Guid actor, HandoffCommand input, string code, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            INSERT INTO admin.operator_handoff(request_id,recovery,issuer,operation_id,reference,digest,expires)
            VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()+interval '15 minutes')
            ON CONFLICT(request_id,recovery,issuer) DO UPDATE SET operation_id=excluded.operation_id,
              reference=excluded.reference,digest=excluded.digest,expires=excluded.expires,claimed=false
            """, conn);
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(input.Action == "recover");
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(input.Reference);
        cmd.Parameters.AddWithValue(OperatorContext.IntentHash(code));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    internal static async Task<EnrollmentTicket?> FindAsync(NpgsqlConnection conn, EnrollmentCodes input, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            SELECT a.request_id,a.recovery,a.operation_id,b.operation_id FROM admin.operator_handoff a
            JOIN admin.operator_handoff b ON a.request_id=b.request_id AND a.recovery=b.recovery AND a.issuer<>b.issuer
            WHERE a.digest=$1 AND b.digest=$2 AND NOT a.claimed AND NOT b.claimed
              AND least(a.expires,b.expires)>clock_timestamp()
            """, conn);
        cmd.Parameters.AddWithValue(OperatorContext.IntentHash(input.First));
        cmd.Parameters.AddWithValue(OperatorContext.IntentHash(input.Second));
        await using var row = await cmd.ExecuteReaderAsync(ct);
        return await row.ReadAsync(ct)
            ? new(row.GetGuid(0), row.GetBoolean(1), row.GetGuid(2), row.GetGuid(3), TotpAlgorithm.GenerateSecretBase32())
            : null;
    }

    internal static async Task<bool> MatchAsync(
        NpgsqlConnection conn, EnrollmentTicket pair, EnrollmentTarget target, bool finish, CancellationToken ct)
    {
        var action = finish ? "DELETE FROM" : "UPDATE";
        var statement = finish ? "" : " SET claimed=true,expires=clock_timestamp()+interval '10 minutes'";
        await using var cmd = new NpgsqlCommand($"""
            {action} admin.operator_handoff{statement}
            WHERE request_id=$1 AND recovery=$2 AND claimed=$3 AND issuer IN ($4,$5)
              AND operation_id IN ($6,$7) AND expires>clock_timestamp()
            """, conn);
        cmd.Parameters.AddWithValue(pair.Request);
        cmd.Parameters.AddWithValue(pair.Recovery);
        cmd.Parameters.AddWithValue(finish);
        cmd.Parameters.AddWithValue(target.Proposer);
        cmd.Parameters.AddWithValue(target.Reviewer);
        cmd.Parameters.AddWithValue(pair.First);
        cmd.Parameters.AddWithValue(pair.Second);
        return await cmd.ExecuteNonQueryAsync(ct) == 2;
    }

    internal static async Task<bool> ActivateAsync(
        NpgsqlConnection conn, EnrollmentTarget target, EnrollmentTicket pair, string hash, long step, CancellationToken ct)
    {
        var sql = pair.Recovery
            ? "UPDATE admin.operator_factor SET password_hash=$2,totp_secret=$3 WHERE operator_id=$1"
            : "INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING";
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(target.Id);
        cmd.Parameters.AddWithValue(hash);
        cmd.Parameters.AddWithValue(pair.Secret);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return false;
        }
        cmd.Parameters.Clear();
        cmd.Parameters.AddWithValue(target.Id);
        cmd.CommandText = "UPDATE admin.operator_account SET version=gen_random_uuid(),state='active' WHERE id=$1";
        await cmd.ExecuteNonQueryAsync(ct);
        cmd.CommandText = "UPDATE admin.session SET revoked=clock_timestamp() WHERE operator_id=$1 AND revoked IS NULL";
        await cmd.ExecuteNonQueryAsync(ct);
        cmd.Parameters.Clear();
        cmd.CommandText = """
            INSERT INTO admin.last_factor(operator_name,step) VALUES ($1,$2)
            ON CONFLICT(operator_name) DO UPDATE SET step=excluded.step
            """;
        cmd.Parameters.AddWithValue(target.Name);
        cmd.Parameters.AddWithValue(step);
        await cmd.ExecuteNonQueryAsync(ct);
        if (pair.Recovery)
        {
            cmd.Parameters.Clear();
            cmd.CommandText = "UPDATE admin.operator_recovery SET activated=clock_timestamp() WHERE id=$1";
            cmd.Parameters.AddWithValue(pair.Request);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        return true;
    }
}
