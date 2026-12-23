using System.Globalization;
using System.Text.Json;
using Npgsql;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Publisher;

internal sealed record Job(Guid Id, Guid Draft, Guid Lease, string Action, Guid Actor, int Attempts);
internal sealed record Authorized(Job Job, PublishingCandidate Candidate, Attestation Target, string Digest)
{
    internal string[] SiblingLogouts { get; init; } = [];
}
internal sealed record Check(string Name, bool Passed, string Detail);

internal sealed class ReleaseQueue(IConfiguration config)
{
    internal async Task<Job?> ClaimAsync(NpgsqlConnection db, CancellationToken ct)
    {
        if (!config.GetValue("Publishing:Enabled", false))
        {
            return null;
        }
        const string sql = """
            UPDATE identity_application_operations SET lease_id=gen_random_uuid(), lease_until=clock_timestamp()+interval '90 seconds',
              attempts=attempts+1,status='running'
            WHERE id=(SELECT id FROM identity_application_operations
              WHERE (status='queued' AND retry_at<=now()) OR (status='running' AND lease_until<now())
              ORDER BY retry_at,id FOR UPDATE SKIP LOCKED LIMIT 1)
            RETURNING id,draft_id,lease_id,action,actor,attempts
            """;
        await using var cmd = new NpgsqlCommand(sql, db);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct)
            ? new Job(r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetString(3), r.GetGuid(4), r.GetInt32(5))
            : null;
    }

    private const string LockSql = """
        SELECT o.id FROM admin.operator_account o
        JOIN identity_registration_drafts d ON d.id=@draft
        JOIN identity_application_operations j ON j.id=@job AND j.draft_id=d.id
        WHERE o.id IN (d.proposer,d.approver,j.actor,d.release_by) ORDER BY o.id FOR SHARE OF o;
        SELECT p.product FROM identity_products p JOIN identity_registration_drafts d ON p.product=d.product
          WHERE d.id=@draft FOR UPDATE OF p;
        SELECT r.client_id FROM identity_client_registrations r JOIN identity_registration_drafts d ON r.product=d.product
          WHERE d.id=@draft ORDER BY r.client_id FOR UPDATE OF r;
        SELECT s.id FROM identity_application_setups s WHERE s.draft_id=@draft FOR UPDATE;
        SELECT id FROM identity_registration_drafts WHERE id=@draft FOR UPDATE;
        """;

    private const string AuthoritySql = """
        SELECT d.candidate::text,d.digest,d.client_id,d.product,d.proposer_version,d.base_revision,d.reason,
          j.intent_hash,j.reason,w.owner,w.environment,w.public_origins,w.receiver_origin,w.approved_addresses,w.public_addresses,
          w.evidence,w.expires_at,w.certificate,w.version,d.state,
          r.xmin::text,coalesce(p.generation,0),p.workload,p.event_endpoint,r.admission_held,
          (e.id IS NOT NULL AND d.release_at>now()-interval '5 minutes'),s.new_product,
          '*'=ANY(a.product_scopes),p.event_confirmation,
          ARRAY(SELECT x.backchannel_logout_uri FROM identity_client_registrations x
            WHERE x.product=d.product AND x.client_id<>d.client_id ORDER BY x.client_id),w.origin_ips
        FROM identity_registration_drafts d
        JOIN identity_application_setups s ON s.id=d.setup_id AND s.draft_id=d.id AND s.creator=d.proposer
          AND NOT s.closed AND NOT s.discarded AND s.application_id::text=d.candidate->'Registration'->>'ApplicationId'
        JOIN identity_application_operations j ON j.id=$2 AND j.draft_id=d.id
        JOIN identity_workload_directory w ON w.workload=d.candidate->>'Workload' AND w.expires_at>clock_timestamp()
        JOIN admin.operator_account a ON a.id=d.proposer AND a.version=d.proposer_version
          AND a.state='active' AND 'applications.manage'=ANY(a.grants)
        JOIN admin.operator_account b ON b.id=d.approver AND b.version=d.approver_version
          AND b.state='active' AND 'applications.approve'=ANY(b.grants)
        JOIN admin.operator_account c ON c.id=j.actor AND c.version=j.actor_version AND c.state='active'
          AND 'applications.publish'=ANY(c.grants)
        LEFT JOIN admin.operator_account e ON e.id=d.release_by AND e.version=d.release_version AND e.state='active'
          AND 'applications.emergency'=ANY(e.grants) AND ('*'=ANY(e.product_scopes) OR d.product=ANY(e.product_scopes))
        LEFT JOIN identity_products p ON p.product=d.product
        LEFT JOIN identity_client_registrations r ON r.client_id=d.client_id
        WHERE d.id=$1 AND j.lease_id=$3 AND j.status='running' AND j.lease_until>clock_timestamp()
          AND j.expires_at>clock_timestamp() AND j.expires_at<=j.requested_at+interval '5 minutes'
          AND d.approved_at>clock_timestamp()-interval '24 hours' AND d.cancelled_at IS NULL
          AND NOT EXISTS (SELECT FROM identity_products x WHERE x.workload=w.workload AND x.product<>d.product)
          AND NOT EXISTS (SELECT FROM identity_bindings x JOIN identity_registration_drafts y ON x.candidate_id=y.id
            WHERE x.workload=w.workload AND y.product<>d.product AND y.cancelled_at IS NULL)
          AND d.approver<>d.proposer AND j.actor<>d.proposer AND d.generation IS NULL
          AND ('*'=ANY(a.product_scopes) OR (NOT s.new_product AND d.product=ANY(a.product_scopes)))
          AND ('*'=ANY(b.product_scopes) OR (NOT s.new_product AND d.product=ANY(b.product_scopes)))
          AND ('*'=ANY(c.product_scopes) OR (NOT s.new_product AND d.product=ANY(c.product_scopes)))
          AND ((d.base_revision=0 AND r.client_id IS NULL) OR
            (r.active_revision=d.base_revision AND r.product=d.product AND NOT r.disabled
             AND r.application_id=d.candidate->'Registration'->>'ApplicationId'))
          AND (j.action='publish' OR d.evidence_expires>clock_timestamp())
          AND (j.action<>'publish' OR NOT EXISTS(SELECT FROM identity_publication_stage s WHERE s.draft_id=d.id))
        FOR UPDATE OF j,w
        """;

    internal async Task<Authorized> LockAndValidateAsync(NpgsqlConnection db, Job job, CancellationToken ct)
    {
        if (job.Action == "verify")
        {
            // Queued before checks became part of publishing. The approval is still valid.
            throw new Blocked("Checks are now part of publishing. Choose Check and publish. No new review is needed.");
        }
        await using var cmd = new NpgsqlCommand(LockSql, db);
        cmd.Parameters.AddWithValue("draft", job.Draft);
        cmd.Parameters.AddWithValue("job", job.Id);
        await cmd.ExecuteNonQueryAsync(ct);
        cmd.Parameters.Clear();
        cmd.CommandText = AuthoritySql;
        cmd.Parameters.AddWithValue(job.Draft);
        cmd.Parameters.AddWithValue(job.Id);
        cmd.Parameters.AddWithValue(job.Lease);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct) || !config.GetValue("Publishing:Enabled", false))
        {
            throw new Blocked("Authority, base or approval expired. Refresh and request independent review.");
        }
        var candidate = JsonSerializer.Deserialize<PublishingCandidate>(r.GetString(0))!;
        var app = candidate.Registration;
        var digest = candidate.Digest();
        var target = new Attestation(candidate.Workload, r.GetString(9), r.GetString(10), r.GetFieldValue<string[]>(11),
            r.GetString(12), r.GetFieldValue<string[]>(13), r.GetFieldValue<string[]>(14), r.GetString(15),
            r.GetDateTime(16), r.GetString(17))
        {
            OriginIps = r.GetFieldValue<string[]>(30)
        };
        if (digest != r.GetString(1) || app.ClientId != r.GetString(2) || app.Product != r.GetString(3)
            || candidate.ProposerVersion != r.GetGuid(4) || candidate.BaseRevision != r.GetInt64(5) || candidate.Reason != r.GetString(6)
            || Intent(job, digest, r.GetString(8)) != r.GetString(7) || candidate.DestinationVersion != r.GetGuid(18)
            || candidate.Issuer != config["IdentityPlatform:IssuerUri"]?.TrimEnd('/') || !WorkloadTrust.Valid(target, config)
            || ClientRegistration.Create(app, DateTimeOffset.UtcNow, candidate.InvitationDays).IsError
            || app.Environment != target.Environment || app.Owner != target.Owner || app.Platform != "web"
            || app.ClientType != "confidential" || !app.KeyReferences.SequenceEqual([app.ClientId])
            || app.Scopes.Any(s => s is not ("openid" or "email" or "profile")))
        {
            throw new Blocked("The approval no longer matches this server or application. Review the connection again.");
        }
        ValidateState(job, candidate, r);
        var siblings = r.GetFieldValue<string[]>(29);
        await r.CloseAsync();
        await ConfirmProofsAsync(db, job, digest, ct);
        return new Authorized(job, candidate, target, digest)
        {
            SiblingLogouts = siblings.Select(uri => target.ReceiverOrigin + new Uri(uri).AbsolutePath).ToArray()
        };
    }

    private static void ValidateState(Job job, PublishingCandidate candidate, NpgsqlDataReader r)
    {
        var app = candidate.Registration;
        if (!Transition(job.Action, r.GetString(19))
            || candidate.RegistrationVersion != (r.IsDBNull(20) ? null : r.GetString(20))
            || candidate.ProductGeneration != r.GetInt64(21) || r.GetBoolean(26) != r.IsDBNull(22)
            || candidate.Evidence != r.GetString(15)
            || (!r.IsDBNull(22) && (candidate.Workload != r.GetString(22) || (!r.GetBoolean(27)
                && (app.EventEndpointUri != r.GetString(23) || candidate.EventConfirmation != r.GetBoolean(28))))))
        {
            throw new Blocked("A product or client setting changed. Refresh the draft and review sibling impact.");
        }
        if (job.Action == "activate" && !r.IsDBNull(24) && r.GetBoolean(24) && (r.IsDBNull(25) || !r.GetBoolean(25)))
        {
            throw new Blocked("Sign-in is held. An independent emergency release for this revision is required.");
        }
    }

    private static async Task ConfirmProofsAsync(NpgsqlConnection db, Job job, string digest, CancellationToken ct)
    {
        const string sql = """
            SELECT j.action,j.reason,o.intent_hash FROM identity_application_operations j
            JOIN admin.operator_proof o ON o.operation_id=j.id AND o.consumed IS NOT NULL AND o.expires=j.expires_at
            JOIN admin.session s ON s.id=o.session_id AND s.operator_id=j.actor AND s.version=j.actor_version
            WHERE j.id=$1 AND o.grant_name='applications.publish'
            UNION ALL
            SELECT 'approve',d.approval_reason,o.intent_hash FROM identity_registration_drafts d
            JOIN admin.operator_proof o ON o.operation_id=d.approval_operation AND o.consumed IS NOT NULL
            JOIN admin.session s ON s.id=o.session_id AND s.operator_id=d.approver AND s.version=d.approver_version
            WHERE d.id=$2 AND o.grant_name='applications.approve' AND o.consumed<=o.expires AND d.approved_at<=o.expires
            UNION ALL
            SELECT 'recover',d.release_reason,o.intent_hash FROM identity_registration_drafts d
            JOIN admin.operator_proof o ON o.operation_id=d.release_operation AND o.consumed IS NOT NULL AND o.expires>now()
            JOIN admin.session s ON s.id=o.session_id AND s.operator_id=d.release_by AND s.version=d.release_version
            WHERE d.id=$2 AND o.grant_name='applications.emergency'
            """;
        await using var cmd = new NpgsqlCommand(sql, db);
        cmd.Parameters.AddWithValue(job.Id);
        cmd.Parameters.AddWithValue(job.Draft);
        var confirmed = new HashSet<string>(StringComparer.Ordinal);
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                var action = reader.GetString(0);
                var hash = CredentialBroker.Hash(Intent(job with { Action = action }, digest, reader.GetString(1)));
                if (Convert.ToHexString(reader.GetFieldValue<byte[]>(2)) == hash)
                {
                    confirmed.Add(action);
                }
            }
        }
        cmd.CommandText = """
            SELECT admission_held FROM identity_client_registrations r JOIN identity_registration_drafts d ON r.client_id=d.client_id
              JOIN identity_application_operations j ON j.draft_id=d.id WHERE j.id=$1 AND d.id=$2
            """;
        if (!confirmed.Contains(job.Action) || !confirmed.Contains("approve")
            || (job.Action == "activate" && !confirmed.Contains("recover") && await cmd.ExecuteScalarAsync(ct) is true))
        {
            throw new Blocked("The authentication receipt has expired or changed. Confirm again.");
        }
    }

    internal static string Intent(Job job, string digest, string reason)
    {
        string[] fields = ["publishing", job.Draft.ToString("D"), job.Action, digest, reason.Trim()];
        return CredentialBroker.Hash(string.Concat(fields.Select(f => f.Length.ToString(CultureInfo.InvariantCulture) + ":" + f)));
    }

    internal static bool Transition(string action, string state) => (action, state) switch
    {
        ("publish", "submitted" or "verified") or ("activate", "published") => true,
        _ => false
    };

    internal static async Task FinishAsync(
        NpgsqlConnection db, Job job, List<Check> checks, string? error, bool retry, CancellationToken ct)
    {
        const string sql = """
            WITH changed AS (
              UPDATE identity_application_operations SET status=$3, lease_id=NULL,lease_until=NULL,checks=$4::jsonb,
                completed_at=CASE WHEN $3='queued' THEN NULL ELSE clock_timestamp() END,
                retry_at=clock_timestamp()+interval '3 seconds',failure=$5
              WHERE id=$1 AND lease_id=$2 AND lease_until>clock_timestamp() AND status='running'
              RETURNING id,draft_id
            ) INSERT INTO identity_publication_history(draft_id,operation,outcome,detail)
              SELECT draft_id,id,$3,coalesce($5,'ok') FROM changed
            """;
        await using var cmd = new NpgsqlCommand(sql, db);
        cmd.Parameters.AddWithValue(job.Id);
        cmd.Parameters.AddWithValue(job.Lease);
        cmd.Parameters.AddWithValue(retry ? "queued" : error is null ? "completed" : "failed");
        cmd.Parameters.AddWithValue(JsonSerializer.Serialize(checks, JsonSerializerOptions.Web));
        cmd.Parameters.AddWithValue(NpgsqlTypes.NpgsqlDbType.Text, (object?)error ?? DBNull.Value);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            throw new Blocked("Operation lease lost.");
        }
    }
}
