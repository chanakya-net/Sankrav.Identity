using Npgsql;

namespace Sankrav.Identity.Publisher;

internal sealed record Departure(string Kind, string Instance, string Evidence);

internal static class ReplicaRetirement
{
    // The directory independently verifies a permanent deployment departure. Silence alone never shrinks quorum.
    internal static async Task<IResult> RetireAsync(
        HttpContext http, Departure departure, NpgsqlDataSource db, IConfiguration config)
    {
        if (!WorkloadTrust.IsPrincipal(http, config, "Directory"))
        {
            return Results.Unauthorized();
        }
        if (departure.Kind is not ("host" or "worker") || !Safe(departure.Instance) || !Safe(departure.Evidence))
        {
            return Results.BadRequest();
        }
        const string sql = """
            WITH retired AS (
              DELETE FROM identity_registry_observations o
              WHERE kind=$1 AND instance=$2 AND observed_at<now()-interval '30 seconds'
                AND ($1='host' OR NOT EXISTS (SELECT FROM identity_delivery_observation w
                  WHERE w.instance=$2 AND w.observed_at>=now()-interval '30 seconds'))
              RETURNING kind,instance
            ), delivery AS (
              DELETE FROM identity_delivery_observation w USING retired r WHERE r.kind='worker' AND r.instance=w.instance
                AND w.observed_at<now()-interval '30 seconds'
            ), proofs AS (
              DELETE FROM identity_reader_proofs p USING retired r WHERE p.kind=r.kind AND p.instance=r.instance
            )
            INSERT INTO identity_publication_history(outcome,detail)
              SELECT 'replica.retired',kind||' '||instance||' '||$3 FROM retired
            """;
        await using var cmd = db.CreateCommand(sql);
        cmd.Parameters.AddWithValue(departure.Kind);
        cmd.Parameters.AddWithValue(departure.Instance);
        cmd.Parameters.AddWithValue(departure.Evidence);
        return await cmd.ExecuteNonQueryAsync(http.RequestAborted) == 1 ? Results.NoContent() : Results.Conflict();
    }

    private static bool Safe(string value) => value is { Length: >= 1 and <= 253 }
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');
}
