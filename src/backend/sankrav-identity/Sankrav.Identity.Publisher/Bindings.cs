using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Publisher;

internal sealed record Receipt(long Generation, Dictionary<string, string> Versions, bool? Smoke);
internal sealed record Profile(
    Guid CandidateId, string Workload, long Generation, bool Active, string Issuer, string Product, string ClientId,
    string RedirectUri, string LogoutUri, string EventEndpoint, string BackchannelLogoutUri, string[] Scopes,
    bool Invitations, bool EventConfirmation, Dictionary<string, string> Versions);

internal static class Bindings
{
    private static readonly TimeSpan Recheck = TimeSpan.FromSeconds(10);

    private const string Eligible = """
        FROM identity_bindings b JOIN identity_registration_drafts d ON d.id=b.candidate_id
        JOIN identity_workload_directory w ON w.workload=b.workload
        WHERE w.certificate=$1 AND w.expires_at>now() AND d.cancelled_at IS NULL
          AND (b.active OR (b.generation=0 AND d.approved_at>now()-interval '24 hours'
            AND w.version=(d.candidate->>'DestinationVersion')::uuid))
        """;

    private static async Task<List<Profile>> LoadAsync(HttpContext http, NpgsqlDataSource db, Guid? id = null)
    {
        const string sql = """
            SELECT b.candidate_id,b.generation,b.active,b.versions::text,d.candidate::text,
              (SELECT event_confirmation FROM identity_products WHERE product=d.product),
              (SELECT event_endpoint_uri FROM identity_client_registrations WHERE client_id=b.client_id),
              (SELECT backchannel_logout_uri FROM identity_client_registrations WHERE client_id=b.client_id)
            """ + " " + Eligible;
        await using var cmd = db.CreateCommand(sql + " AND ($2::uuid IS NULL OR b.candidate_id=$2) ORDER BY b.candidate_id");
        cmd.Parameters.AddWithValue(http.Items["fingerprint"]!);
        cmd.Parameters.AddWithValue((object?)id ?? DBNull.Value);
        await using var reader = await cmd.ExecuteReaderAsync(http.RequestAborted);
        var profiles = new List<Profile>();
        while (await reader.ReadAsync(http.RequestAborted))
        {
            var candidate = JsonSerializer.Deserialize<PublishingCandidate>(reader.GetString(4))!;
            var app = candidate.Registration;
            profiles.Add(new Profile(reader.GetGuid(0), candidate.Workload, reader.GetInt64(1), reader.GetBoolean(2),
                candidate.Issuer, app.Product, app.ClientId, app.RedirectUris[0], app.LogoutUris[0],
                reader.GetBoolean(2) ? reader.GetString(6) : app.EventEndpointUri!,
                reader.GetBoolean(2) ? reader.GetString(7) : app.BackchannelLogoutUri!, app.Scopes.ToArray(), candidate.Invitations,
                reader.GetBoolean(2) ? reader.GetBoolean(5) : candidate.EventConfirmation,
                JsonSerializer.Deserialize<Dictionary<string, string>>(reader.GetString(3))!));
        }
        return profiles;
    }

    internal static async Task<IResult> GetAsync(HttpContext http, NpgsqlDataSource db, BindingChanges changes)
    {
        var known = http.Request.Headers.IfNoneMatch;
        var wait = Wait(http.Request);
        var started = Stopwatch.GetTimestamp();
        while (true)
        {
            // Take the signal before reading, so a change during the read still ends the wait.
            var next = changes.Next;
            await ServerReview.ObserveAsync(http, db);
            var profiles = await LoadAsync(http, db);
            var tag = profiles.Count == 0 ? null : "\"" + CredentialBroker.Hash(JsonSerializer.Serialize(profiles)) + "\"";
            var unchanged = tag is null ? known.Count == 0 : known.Contains(tag);
            var remaining = wait - Stopwatch.GetElapsedTime(started);
            if (!unchanged || remaining <= TimeSpan.Zero || changes.Closed || await NeedsReceiptAsync(http, db))
            {
                http.Response.Headers.ETag = tag;
                return tag is null ? Results.NoContent() : unchanged ? Results.StatusCode(304) : Results.Ok(profiles);
            }

            // Approvals can also end without a signal, so look again regularly.
            await Task.WhenAny(next, Task.Delay(remaining < Recheck ? remaining : Recheck, http.RequestAborted));
            http.RequestAborted.ThrowIfCancellationRequested();
        }
    }

    // A server that does not ask to wait gets an immediate answer. Azure's proxy ends a silent request after 240 seconds.
    private static TimeSpan Wait(HttpRequest request) =>
        request.Headers["Prefer"].ToString() is ['w', 'a', 'i', 't', '=', .. var seconds]
            && int.TryParse(seconds, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            ? TimeSpan.FromSeconds(Math.Min(value, 200))
            : TimeSpan.Zero;

    // An operator's request needs a fresh receipt, so an open wait must end for it.
    private static async Task<bool> NeedsReceiptAsync(HttpContext http, NpgsqlDataSource db)
    {
        const string sql = "SELECT EXISTS(SELECT 1 " + Eligible + """
             AND ((b.active AND b.acknowledged_at IS NULL) OR (NOT b.active
              AND (b.acknowledged_at IS NULL OR b.acknowledged_at<now()-interval '15 seconds')
              AND EXISTS(SELECT FROM identity_application_operations o
                WHERE o.draft_id=d.id AND o.status IN ('queued','running') AND o.expires_at>now()))))
            """;
        await using var cmd = db.CreateCommand(sql);
        cmd.Parameters.AddWithValue(http.Items["fingerprint"]!);
        return await cmd.ExecuteScalarAsync(http.RequestAborted) is true;
    }

    internal static async Task<IResult> SecretAsync(
        HttpContext http, NpgsqlDataSource db, CredentialBroker broker, Guid candidateId, string name)
    {
        var profile = (await LoadAsync(http, db, candidateId)).SingleOrDefault();
        if (profile is null || !profile.Versions.TryGetValue(name, out var expected))
        {
            return Results.NotFound();
        }
        var value = await broker.ReadAsync(name, http.RequestAborted);
        if (value is null || CredentialBroker.Hash(value) != expected || (await LoadAsync(http, db, candidateId)).Count != 1)
        {
            return Results.NotFound();
        }
        const string record = """
            UPDATE identity_bindings SET reads=array_append(reads,$2)
            WHERE candidate_id=$1 AND NOT active AND NOT $2=ANY(reads) AND versions->>$2=$3
            """;
        if (!profile.Active)
        {
            await using var cmd = db.CreateCommand(record);
            cmd.Parameters.AddWithValue(candidateId);
            cmd.Parameters.AddWithValue(name);
            cmd.Parameters.AddWithValue(expected);
            await cmd.ExecuteNonQueryAsync(http.RequestAborted);
        }
        return Results.Text(value);
    }

    internal static async Task<IResult> AcknowledgeAsync(HttpContext http, NpgsqlDataSource db, Guid candidateId, Receipt receipt)
    {
        const string sql = """
            UPDATE identity_bindings SET acknowledged_at=now(),smoke=coalesce(smoke,$5)
            WHERE candidate_id IN (SELECT b.candidate_id
            """ + " " + Eligible + """
             AND b.candidate_id=$2 AND b.generation=$3 AND b.versions=$4::jsonb
             AND (b.active OR b.reads @> ARRAY(SELECT jsonb_object_keys(b.versions)))
             AND ($5::boolean IS NULL OR (b.active AND (b.smoke IS NULL OR b.smoke=$5))))
             AND generation=$3 AND ($5 IS NULL OR smoke IS NULL OR smoke=$5)
            """;
        await using var cmd = db.CreateCommand(sql);
        cmd.Parameters.AddWithValue(http.Items["fingerprint"]!);
        cmd.Parameters.AddWithValue(candidateId);
        cmd.Parameters.AddWithValue(receipt.Generation);
        cmd.Parameters.AddWithValue(JsonSerializer.Serialize(receipt.Versions));
        cmd.Parameters.AddWithValue(NpgsqlTypes.NpgsqlDbType.Boolean, (object?)receipt.Smoke ?? DBNull.Value);
        return await cmd.ExecuteNonQueryAsync(http.RequestAborted) == 1 ? Results.NoContent() : Results.Conflict();
    }
}
