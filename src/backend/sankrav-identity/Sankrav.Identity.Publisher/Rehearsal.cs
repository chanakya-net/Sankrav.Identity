using System.Text.Json;
using System.Text.RegularExpressions;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Publisher;

internal sealed record RehearsalReport(string Digest, string Issuer, string Evidence, Dictionary<string, bool> Results);

internal static partial class Rehearsal
{
    [GeneratedRegex("^[a-zA-Z0-9._-]{4,100}\\z")]
    private static partial Regex EvidencePattern();

    private const string Pending = """
        FROM identity_application_operations j JOIN identity_registration_drafts d ON d.id=j.draft_id
        JOIN identity_publication_stage p ON p.draft_id=d.id AND p.digest=d.digest
        WHERE j.action='test' AND j.status IN ('queued','running') AND j.expires_at>now() AND d.cancelled_at IS NULL
          AND d.state='published' AND d.evidence_expires>now() AND d.approved_at>now()-interval '24 hours'
        """;

    internal static async Task<IResult> PendingAsync(HttpContext http, NpgsqlDataSource db, IConfiguration config)
    {
        if (!WorkloadTrust.IsPrincipal(http, config, "Rehearsal"))
        {
            return Results.Unauthorized();
        }
        await using var cmd = db.CreateCommand("SELECT j.id,d.digest,d.candidate::text " + Pending + " ORDER BY j.requested_at LIMIT 20");
        await using var r = await cmd.ExecuteReaderAsync(http.RequestAborted);
        var items = new List<object>();
        while (await r.ReadAsync(http.RequestAborted))
        {
            var candidate = JsonSerializer.Deserialize<PublishingCandidate>(r.GetString(2))!;
            items.Add(new { operation = r.GetGuid(0), digest = r.GetString(1), candidate });
        }
        return Results.Ok(items);
    }

    internal static async Task<IResult> ReportAsync(
        HttpContext http, Guid id, RehearsalReport report, NpgsqlDataSource db, IConfiguration config)
    {
        if (!WorkloadTrust.IsPrincipal(http, config, "Rehearsal"))
        {
            return Results.Unauthorized();
        }
        if (report.Issuer != config["Publishing:RehearsalIssuer"] || !Uri.TryCreate(report.Issuer, UriKind.Absolute, out var issuer)
            || issuer.Scheme != "https" || report.Issuer.TrimEnd('/') == config["IdentityPlatform:IssuerUri"]?.TrimEnd('/')
            || !EvidencePattern().IsMatch(report.Evidence ?? "") || report.Results is null
            || report.Results.Keys.Any(key => !Required.Contains(key, StringComparer.Ordinal)))
        {
            return Results.BadRequest();
        }
        const string sql = """
            INSERT INTO identity_rehearsal(operation,digest,versions,issuer,evidence,results)
            SELECT j.id,d.digest,p.versions,$3,$4,$5::jsonb
            """ + " " + Pending + " AND j.id=$1 AND d.digest=$2 ON CONFLICT DO NOTHING";
        await using var cmd = db.CreateCommand(sql);
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(report.Digest);
        cmd.Parameters.AddWithValue(report.Issuer);
        cmd.Parameters.AddWithValue(report.Evidence!);
        cmd.Parameters.AddWithValue(JsonSerializer.Serialize(report.Results));
        return await cmd.ExecuteNonQueryAsync(http.RequestAborted) == 1 ? Results.NoContent() : Results.Conflict();
    }

    private static readonly string[] Required = ["callback", "pkce", "status", "signals", "logout", "events", "invitations",
        "confirmation", "enrollment", "freshSignIn"];

    internal static async Task<string?> VerifyAsync(NpgsqlConnection db, Authorized request, string versions, List<Check> checks,
        CancellationToken ct)
    {
        const string sql = """
            SELECT results::text,evidence FROM identity_rehearsal WHERE operation=$1 AND digest=$2 AND versions=$3::jsonb
            AND recorded_at>now()-interval '24 hours'
            """;
        await using var cmd = new NpgsqlCommand(sql, db);
        cmd.Parameters.AddWithValue(request.Job.Id);
        cmd.Parameters.AddWithValue(request.Digest);
        cmd.Parameters.AddWithValue(versions);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return null;
        }
        var results = JsonSerializer.Deserialize<Dictionary<string, bool>>(r.GetString(0))!;
        var app = request.Candidate;
        foreach (var key in Required)
        {
            if ((key == "invitations" && !app.Invitations) || (key == "confirmation" && !app.EventConfirmation)
                || (key == "enrollment" && !app.BoundEnrollment) || (key == "freshSignIn" && !app.SignInAfterSetup))
            {
                continue;
            }
            checks.Add(new(key, results.GetValueOrDefault(key), r.GetString(1)));
        }
        if (checks.Any(c => !c.Passed))
        {
            throw new Blocked("Rehearsal failed. Ask the product owner to correct the failed checks and retry.");
        }
        return r.GetString(1);
    }
}
