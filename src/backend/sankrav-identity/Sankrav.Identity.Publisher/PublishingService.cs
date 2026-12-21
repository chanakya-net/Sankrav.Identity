using System.Text.Json;
using Npgsql;

namespace Sankrav.Identity.Publisher;

internal sealed partial class PublishingService(
    NpgsqlDataSource database, ReleaseQueue queue, CredentialBroker broker, PublicationChecks checks,
    ILogger<PublishingService> logger) : BackgroundService
{
    [LoggerMessage(Level = LogLevel.Warning, Message = "Publisher deferred an operation ({Kind}).")]
    private static partial void Deferred(ILogger logger, string kind);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var nextMaintenance = DateTimeOffset.MinValue;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var db = await database.OpenConnectionAsync(stoppingToken);
                // One active reconciler per database. Session lock is released on disconnect and explicitly before pool return.
                await using var leader = new NpgsqlCommand("SELECT pg_try_advisory_lock(501648982)", db);
                if (await leader.ExecuteScalarAsync(stoppingToken) is true)
                {
                    try
                    {
                        nextMaintenance = await TickAsync(db, nextMaintenance, stoppingToken);
                    }
                    finally
                    {
                        leader.CommandText = "SELECT pg_advisory_unlock(501648982)";
                        await leader.ExecuteScalarAsync(CancellationToken.None);
                    }
                }
            }
            catch (Exception error) when (!stoppingToken.IsCancellationRequested)
            {
                Deferred(logger, error.GetType().Name);
            }
            await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
        }
    }

    private async Task<DateTimeOffset> TickAsync(NpgsqlConnection db, DateTimeOffset nextMaintenance, CancellationToken ct)
    {
        await ObserveAsync(db, ct);
        if (DateTimeOffset.UtcNow >= nextMaintenance)
        {
            await CleanAsync(db, ct);
            nextMaintenance = DateTimeOffset.UtcNow.AddSeconds(30);
        }
        if (await queue.ClaimAsync(db, ct) is Job job)
        {
            await RunAsync(db, job, ct);
        }
        return nextMaintenance;
    }

    internal async Task RunAsync(NpgsqlConnection db, Job job, CancellationToken stoppingToken)
    {
        var evidence = new List<Check>();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        limit.CancelAfter(TimeSpan.FromSeconds(60));
        var ct = limit.Token;
        try
        {
            Authorized request;
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                request = await queue.LockAndValidateAsync(db, job, ct);
                await tx.CommitAsync(ct);
            }
            await checks.ProbeAsync(request, evidence, ct);
            var values = await broker.PrepareAsync(db, request.Candidate, job.Action == "verify", ct);
            var versions = JsonSerializer.Serialize(values);
            await using var transaction = await db.BeginTransactionAsync(ct);
            var current = await queue.LockAndValidateAsync(db, job, ct);
            if (current.Digest != request.Digest)
            {
                throw new Blocked("Submission changed. Request a new review.");
            }
            var pending = await AdvanceAsync(db, current, versions, evidence, ct);
            await ReleaseQueue.FinishAsync(db, job, evidence, pending, pending != null && job.Attempts < 35, ct);
            await transaction.CommitAsync(ct);
        }
        catch (Exception error) when (!stoppingToken.IsCancellationRequested)
        {
            var reason = error is Blocked ? error.Message : Failure(error);
            evidence.Add(new(job.Action, false, reason));
            var kind = error is PostgresException pg ? pg.SqlState : error.GetType().Name;
            Deferred(logger, kind);
            await ReleaseQueue.FinishAsync(db, job, evidence, reason, error is not Blocked && job.Attempts < 3, stoppingToken);
        }
    }

    private static string Failure(Exception error) => error switch
    {
        System.Net.Sockets.SocketException => "DNS lookup failed. Ask the network owner to check private DNS and retry.",
        HttpRequestException => "Could not reach a reviewed route. Ask the owner to check private routing and TLS, then retry.",
        Azure.RequestFailedException or IOException => "Secret service unavailable. Ask the platform owner to restore access and retry.",
        _ => "The operation could not complete. Ask the platform owner to check service health, then retry."
    };

    private async Task<string?> AdvanceAsync(
        NpgsqlConnection db, Authorized request, string versions, List<Check> evidence, CancellationToken ct)
    {
        var job = request.Job;
        await using var cmd = new NpgsqlCommand("", db);
        cmd.Parameters.AddWithValue(job.Draft);
        cmd.Parameters.AddWithValue(versions);
        cmd.Parameters.AddWithValue(request.Digest);
        if (job.Action == "verify")
        {
            cmd.CommandText = """
                INSERT INTO identity_bindings(candidate_id,client_id,workload,versions)
                SELECT id,client_id,candidate->>'Workload',$2::jsonb FROM identity_registration_drafts WHERE id=$1 AND digest=$3
                ON CONFLICT(candidate_id) DO UPDATE SET versions=excluded.versions,created_at=now(),reads=ARRAY[]::text[],
                  acknowledged_at=NULL WHERE NOT identity_bindings.active AND identity_bindings.versions<>excluded.versions
                  AND NOT EXISTS(SELECT FROM identity_publication_stage WHERE draft_id=$1)
                """;
            if (await cmd.ExecuteNonQueryAsync(ct) == 1)
            {
                await using var reset = new NpgsqlCommand("""
                    DELETE FROM identity_reader_proofs WHERE candidate_id=@id;
                    UPDATE identity_registration_drafts SET state='submitted',evidence_expires=NULL WHERE id=@id;
                    SELECT pg_notify('identity_client_registry_changed','*')
                    """, db);
                reset.Parameters.AddWithValue("id", job.Draft);
                await reset.ExecuteNonQueryAsync(ct);
            }
        }
        if (!await checks.ReadersAsync(db, request, versions, ct))
        {
            return "Waiting for the workload and Identity readers. Check adapter connectivity and credential access.";
        }
        evidence.Add(new("Credentials", true, "Workload and Identity readers confirmed the reviewed credentials."));
        if (job.Action == "test" && await Rehearsal.VerifyAsync(db, request, versions, evidence, ct) is null)
        {
            return "Waiting for the independent rehearsal service. Ask the platform owner to check its connection.";
        }
        if (job.Action == "activate")
        {
            cmd.CommandText = """
                SELECT EXISTS (SELECT FROM identity_publication_stage s JOIN identity_application_operations j
                  ON j.draft_id=s.draft_id AND j.action='test' AND j.status='completed'
                  JOIN identity_rehearsal r ON r.operation=j.id AND r.digest=s.digest AND r.versions=s.versions
                  WHERE s.draft_id=$1 AND s.versions=$2::jsonb AND s.digest=$3 AND r.recorded_at>now()-interval '24 hours')
                """;
            if (await cmd.ExecuteScalarAsync(ct) is not true)
            {
                throw new Blocked("Rehearsal evidence has expired or changed. Run the final checks again.");
            }
            await Activation.ApplyAsync(db, request, versions, ct);
            return null;
        }
        cmd.CommandText = job.Action switch
        {
            "verify" => VerifySql,
            "publish" => StageSql,
            "test" => """
                UPDATE identity_registration_drafts SET state='ready' WHERE id=$1 AND digest=$3 AND EXISTS (
                  SELECT 1 FROM identity_publication_stage WHERE draft_id=$1 AND versions=$2::jsonb AND digest=$3)
                """,
            _ => throw new Blocked("Unknown action.")
        };
        if (await cmd.ExecuteNonQueryAsync(ct) < 1)
        {
            throw new Blocked("Staged credential versions changed. Submit a new revision.");
        }
        return null;
    }

    private const string VerifySql = """
        WITH verified AS (
          INSERT INTO identity_registration_verifications(draft_id,candidate_digest,verified_at,verified_by,evidence_ref)
            SELECT $1,$3,now(),'identity_publisher',$3 FROM identity_bindings WHERE candidate_id=$1 AND versions=$2::jsonb
          ON CONFLICT(draft_id) DO UPDATE SET attempt_id=gen_random_uuid(),verified_at=now()
            WHERE identity_registration_verifications.candidate_digest=excluded.candidate_digest RETURNING draft_id
        )
        UPDATE identity_registration_drafts SET state='verified',evidence_expires=least(approved_at,now())+interval '24 hours'
          WHERE id IN (SELECT draft_id FROM verified)
        """;

    private const string StageSql = """
        WITH added AS (
          INSERT INTO identity_publication_stage(draft_id,digest,versions,staged_at)
            VALUES($1,$3,$2::jsonb,now()) ON CONFLICT DO NOTHING RETURNING draft_id
        )
        UPDATE identity_registration_drafts SET state='published',published_at=now() WHERE id=$1 AND (
            EXISTS(SELECT 1 FROM added) OR EXISTS (
              SELECT 1 FROM identity_publication_stage WHERE draft_id=$1 AND digest=$3 AND versions=$2::jsonb))
        """;

    internal async Task ObserveAsync(NpgsqlConnection db, CancellationToken ct)
    {
        const string sql = """
            WITH progress AS (
              SELECT d.id,d.client_id,b.smoke,b.acknowledged_at,
                NOT EXISTS(SELECT FROM identity_bindings sibling WHERE sibling.workload=b.workload AND sibling.active
                  AND sibling.candidate_id<>b.candidate_id AND sibling.generation=b.generation AND sibling.acknowledged_at IS NULL)
                  AS siblings_ready,
                ((SELECT count(*) FROM identity_registry_observations WHERE kind='host') >= $1
                 AND (SELECT count(*) FROM identity_registry_observations WHERE kind='worker') >= $2
                 AND NOT EXISTS (SELECT FROM identity_registry_observations o WHERE o.generation<b.generation
                   OR o.observed_at<now()-interval '30 seconds')) AS ready
              FROM identity_registration_drafts d JOIN identity_bindings b ON d.id=b.candidate_id AND b.active
              WHERE d.state='applying'
            ), desired AS (
              SELECT id,
                CASE WHEN smoke=false THEN 'held' WHEN ready AND siblings_ready AND smoke=true THEN 'live'
                  ELSE 'applying' END AS next_state,
                CASE WHEN smoke=false THEN 'Smoke sign-in failed. Sign-in is held.'
                  WHEN NOT ready THEN 'Waiting for Identity Host or delivery worker.'
                  WHEN acknowledged_at IS NULL OR NOT siblings_ready THEN 'Waiting for the product server.'
                  WHEN smoke IS NULL THEN 'Waiting for the product smoke sign-in.' END AS next_failure
              FROM progress
            ), held AS (
              UPDATE identity_client_registrations r SET admission_held=true,updated_at_utc=now(),updated_by='publisher:smoke'
                FROM progress p WHERE r.client_id=p.client_id AND p.smoke=false AND NOT r.admission_held
              RETURNING r.client_id
            ), changed AS (
              UPDATE identity_registration_drafts d SET state=p.next_state, failure=p.next_failure
              FROM desired p WHERE p.id=d.id AND
                (d.state IS DISTINCT FROM p.next_state OR d.failure IS DISTINCT FROM p.next_failure)
              RETURNING d.id,d.state
            ) INSERT INTO identity_publication_history(draft_id,outcome,detail)
              SELECT id,state,'convergence' FROM changed WHERE state<>'applying'
            """;
        await using var cmd = new NpgsqlCommand(sql, db);
        checks.AddCounts(cmd);
        if (await cmd.ExecuteNonQueryAsync(ct) > 0)
        {
            await using var notify = new NpgsqlCommand("SELECT pg_notify('identity_client_registry_changed','*')", db);
            await notify.ExecuteNonQueryAsync(ct);
        }
    }

    internal async Task CleanAsync(NpgsqlConnection db, CancellationToken ct)
    {
        const string sql = """
            DELETE FROM identity_bindings b USING identity_registration_drafts d WHERE b.candidate_id=d.id AND NOT b.active
              AND (d.cancelled_at IS NOT NULL OR d.approved_at<=now()-interval '24 hours');
            SELECT p.name FROM identity_provisioning p WHERE p.recorded_at < now()-interval '2 minutes'
              AND NOT EXISTS (
                SELECT FROM identity_application_operations j JOIN identity_registration_drafts d ON j.draft_id=d.id
                WHERE j.action='verify' AND j.status IN ('queued','running') AND j.expires_at>clock_timestamp()
                  AND d.candidate->>'Workload'=p.workload AND d.cancelled_at IS NULL)
              AND NOT EXISTS (SELECT FROM identity_effective_credentials e WHERE e.name=p.name)
              AND NOT EXISTS (SELECT FROM identity_bindings b WHERE b.versions ? p.name) LIMIT 64
            """;
        var abandoned = new List<string>();
        await using var cmd = new NpgsqlCommand(sql, db);
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                abandoned.Add(reader.GetString(0));
            }
        }
        foreach (var name in abandoned)
        {
            await broker.RemoveAsync(name, ct);
            await using var remove = new NpgsqlCommand("DELETE FROM identity_provisioning WHERE name=$1", db);
            remove.Parameters.AddWithValue(name);
            await remove.ExecuteNonQueryAsync(ct);
        }
    }
}
