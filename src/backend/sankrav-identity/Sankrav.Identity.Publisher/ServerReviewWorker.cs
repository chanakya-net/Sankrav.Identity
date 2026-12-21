using Microsoft.Extensions.Logging;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Publisher;

internal sealed record ReviewJob(Guid Request, ServerVerdict Verdict);

internal sealed partial class ServerReviewWorker(
    NpgsqlDataSource source, IConfiguration config, IRegistrationNetworkTransport transport, ILogger<ServerReviewWorker> logger)
    : BackgroundService
{
    [LoggerMessage(Level = LogLevel.Warning, Message = "Server review deferred ({Kind}).")]
    private static partial void Deferred(ILogger logger, string kind);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await TickAsync(stoppingToken);
            }
            catch (Exception error) when (!stoppingToken.IsCancellationRequested)
            {
                Deferred(logger, error.GetType().Name);
            }
            await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
        }
    }

    internal async Task TickAsync(CancellationToken ct)
    {
        if (!config.GetValue("Publishing:Enabled", false))
        {
            return;
        }
        await using var conn = await source.OpenConnectionAsync(ct);
        var job = await NextAsync(conn, ct);
        if (job != null)
        {
            await DecideAsync(conn, job, ct);
        }
        if (config.GetValue("Publishing:Enabled", false))
        {
            await InspectAsync(conn, ct);
        }
    }

    private async Task<ReviewJob?> NextAsync(NpgsqlConnection conn, CancellationToken ct)
    {
        const string sql = """
            SELECT v.request_id,v.id,v.approve,v.evidence,v.public_ips,v.private_ips,v.origin_ips
            FROM admin.server_review v JOIN admin.server_request q ON q.id=v.request_id
            WHERE v.completed_at IS NULL AND q.environment=$1 ORDER BY v.submitted_at,v.id LIMIT 1
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(config["Publishing:Environment"]!);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct)
            ? new(r.GetGuid(0), new(r.GetGuid(1), r.GetBoolean(2) ? "approve" : "reject",
                r.GetString(3), r.GetFieldValue<string[]>(4), r.GetFieldValue<string[]>(5))
            { OriginIps = r.GetFieldValue<string[]>(6) })
            : null;
    }

    // Never send operator-supplied network requests. Check only DNS for a validated, observed workload in our zone.
    private async Task InspectAsync(NpgsqlConnection conn, CancellationToken ct)
    {
        const string sql = """
            SELECT id FROM admin.server_request WHERE environment=$1 AND approved IS NULL AND withdrawn_at IS NULL
              AND requested_at>now()-interval '24 hours' AND seen_at>now()-interval '5 minutes' AND certificate_expiry>now()
              AND (checked_at IS NULL OR checked_at<now()-interval '30 seconds')
            ORDER BY checked_at NULLS FIRST,requested_at LIMIT 1
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(config["Publishing:Environment"]!);
        if (await cmd.ExecuteScalarAsync(ct) is not Guid id)
        {
            return;
        }
        var request = await ServerReview.ReadAsync(conn, config, id, ct);
        var (data, error) = await ServerReview.CheckAsync(conn, request, config, transport, ct);
        if (config.GetValue("Publishing:Enabled", false))
        {
            await SaveCheckAsync(conn, id, data, error, false, ct);
        }
    }

    private static async Task SaveCheckAsync(
        NpgsqlConnection conn, Guid id, Attestation? data, string? error, bool decision, CancellationToken ct)
    {
        await using var save = new NpgsqlCommand("""
            UPDATE admin.server_request SET checked_at=clock_timestamp(),check_result=$2,public_ips=$3,private_ips=$4,origin_ips=$6
            WHERE id=$1 AND approved IS NULL AND withdrawn_at IS NULL
              AND ($5 OR checked_at IS NULL OR checked_at<now()-interval '30 seconds')
            """, conn);
        save.Parameters.AddWithValue(id);
        save.Parameters.AddWithValue(error ?? "ready");
        save.Parameters.AddWithValue(data?.PublicAddresses ?? []);
        save.Parameters.AddWithValue(data?.ApprovedAddresses ?? []);
        save.Parameters.AddWithValue(decision);
        save.Parameters.AddWithValue(data?.OriginIps ?? []);
        await save.ExecuteNonQueryAsync(ct);
    }

    private async Task DecideAsync(NpgsqlConnection conn, ReviewJob job, CancellationToken ct)
    {
        var input = job.Verdict;
        var approve = input.Action == "approve";
        var prior = approve ? await ServerReview.ReadAsync(conn, config, job.Request, ct) : null;
        var (data, failure) = approve ? await ServerReview.CheckAsync(conn, prior, config, transport, ct) : (null, null);
        var checkError = failure;
        if (data != null && (!data.PublicAddresses.SequenceEqual(input.PublicAddresses)
            || !data.ApprovedAddresses.SequenceEqual(input.ApprovedAddresses)
            || !data.OriginIps.SequenceEqual(input.OriginIps)))
        {
            failure = "addresses";
        }
        await using var tx = await conn.BeginTransactionAsync(ct);
        var authorized = input.Valid() && await LockReviewerAsync(conn, job, ct);
        await using var guard = new NpgsqlCommand("SELECT pg_advisory_xact_lock(501648983)", conn);
        await guard.ExecuteNonQueryAsync(ct);
        await using var check = new NpgsqlCommand("""
            SELECT 1 FROM admin.server_review v JOIN admin.server_request r ON r.id=v.request_id
            WHERE v.id=$1 AND v.completed_at IS NULL FOR UPDATE OF r,v
            """, conn);
        check.Parameters.AddWithValue(input.OperationId);
        if (await check.ExecuteScalarAsync(ct) == null)
        {
            return;
        }
        var current = await ServerReview.ReadAsync(conn, config, job.Request, ct);
        if (approve && current != null && current == prior)
        {
            await SaveCheckAsync(conn, job.Request, data, checkError, true, ct);
        }
        if (!authorized || !await FreshProofAsync(conn, input.OperationId, ct))
        {
            failure = "denied";
        }
        else if (current == null || approve && current != prior)
        {
            failure = "conflict";
        }
        else if (failure == null)
        {
            var version = Guid.NewGuid();
            if (approve && (data == null || !await ServerReview.LockAuthorityAsync(conn, current, ct)
                || !await ServerReview.ApplyAsync(conn, current, data with { Evidence = input.Evidence }, version, ct)))
            {
                failure = "conflict";
            }
            else
            {
                var decision = new DirectoryDecision(approve, input.Evidence, input.PublicAddresses, input.ApprovedAddresses);
                await ServerReview.FinishAsync(conn, job.Request, decision, version, input.Intent(job.Request), ct);
            }
        }
        await CompleteAsync(conn, job, failure, ct);
        if (config.GetValue("Publishing:Enabled", false))
        {
            await tx.CommitAsync(ct);
        }
    }

    private static async Task<bool> LockReviewerAsync(NpgsqlConnection conn, ReviewJob job, CancellationToken ct)
    {
        const string sql = """
            SELECT 1 FROM admin.server_review v JOIN admin.server_request r ON r.id=v.request_id
            JOIN admin.operator_account a ON a.id=v.reviewer AND a.version=v.reviewer_version
            JOIN admin.session s ON s.id=v.session_id AND s.operator_id=a.id AND s.version=a.version
            JOIN admin.operator_proof p ON p.session_id=s.id AND p.operation_id=v.id
            WHERE v.id=$1 AND v.completed_at IS NULL AND a.id<>r.actor AND a.state='active'
              AND '*'=ANY(a.product_scopes) AND 'applications.read'=ANY(a.grants) AND 'applications.approve'=ANY(a.grants)
              AND p.intent_hash=$2 AND p.grant_name='applications.approve' AND p.consumed IS NOT NULL AND p.consumed<=p.expires
            FOR SHARE OF a,s
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(job.Verdict.OperationId);
        cmd.Parameters.AddWithValue(Convert.FromHexString(CredentialBroker.Hash(job.Verdict.Intent(job.Request))));
        return await cmd.ExecuteScalarAsync(ct) != null;
    }

    private static async Task<bool> FreshProofAsync(NpgsqlConnection conn, Guid operation, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            SELECT 1 FROM admin.server_review v JOIN admin.session s ON s.id=v.session_id
            JOIN admin.operator_proof p ON p.session_id=s.id AND p.operation_id=v.id
            WHERE v.id=$1 AND s.revoked IS NULL AND s.created>clock_timestamp()-interval '4 hours'
              AND s.last_seen>clock_timestamp()-interval '15 minutes' AND p.expires>clock_timestamp()
            """, conn);
        cmd.Parameters.AddWithValue(operation);
        return await cmd.ExecuteScalarAsync(ct) != null;
    }

    private static async Task CompleteAsync(NpgsqlConnection conn, ReviewJob job, string? failure, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            WITH completed AS (
                UPDATE admin.server_review SET completed_at=clock_timestamp(),failure=$2
                WHERE id=$1 RETURNING id,request_id,approve,failure
            ) INSERT INTO identity_publication_history(operation,outcome,detail)
            SELECT id,CASE WHEN failure IS NOT NULL THEN 'server.review.failed' WHEN approve THEN 'server.review.approved'
                       ELSE 'server.review.declined' END,request_id::text FROM completed
            """, conn);
        cmd.Parameters.AddWithValue(job.Verdict.OperationId);
        cmd.Parameters.AddWithValue((object?)failure ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
