using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations;

public static class ReplicaCliOperations
{
    private const string RunningSql = """
        SELECT count(DISTINCT kind) = 2 FROM public.identity_registry_observations
        WHERE instance = ANY($1) AND observed_at >= now() - interval '30 seconds'
        """;

    // Matches Publisher's own retirement: a copy that still reports is never removed.
    private const string RetireSql = """
        WITH retired AS (
          DELETE FROM public.identity_registry_observations o
          WHERE o.instance <> ALL($1) AND o.observed_at < now() - interval '30 seconds'
            AND (o.kind = 'host' OR NOT EXISTS (SELECT FROM public.identity_delivery_observation w
              WHERE w.instance = o.instance AND w.observed_at >= now() - interval '30 seconds'))
          RETURNING o.kind, o.instance
        ), delivery AS (
          DELETE FROM public.identity_delivery_observation w USING retired r
          WHERE r.kind = 'worker' AND r.instance = w.instance AND w.observed_at < now() - interval '30 seconds'
        ), proofs AS (
          DELETE FROM public.identity_reader_proofs p USING retired r WHERE p.kind = r.kind AND p.instance = r.instance
        ), history AS (
          INSERT INTO public.identity_publication_history(outcome, detail)
          SELECT 'replica.retired', kind || ' ' || instance || ' ' || $2 FROM retired
        )
        SELECT (SELECT count(*) FROM retired),
          (SELECT count(*) FROM public.identity_registry_observations o WHERE o.instance <> ALL($1)
            AND NOT EXISTS (SELECT FROM retired r WHERE r.kind = o.kind AND r.instance = o.instance))
        """;

    /// <summary>
    /// Forgets the Host and Worker copies that a release replaced. Publisher otherwise waits for them before it publishes an application.
    /// </summary>
    /// <param name="dbContext">The Identity database, opened as its owner.</param>
    /// <param name="running">The names of every Host and Worker copy that runs now.</param>
    /// <param name="attempts">How often to look, ten seconds apart, while a replaced copy is still stopping.</param>
    public static async Task<int> RetireAsync(IdentityDbContext dbContext, string[] running, int attempts = 30)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        ArgumentNullException.ThrowIfNull(running);
        if (running.Length < 2 || running.Any(string.IsNullOrWhiteSpace))
        {
            Console.Error.WriteLine("Usage: retire-replicas <running copy> <running copy>... (every Host and Worker copy)");
            return 2;
        }

        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            if (await BothReportAsync(dataSource, running) && await RetireSilentAsync(dataSource, running, actor) == 0)
            {
                Console.WriteLine("Only the running copies remain.");
                return 0;
            }

            if (attempt < attempts)
            {
                await Task.Delay(TimeSpan.FromSeconds(10));
            }
        }

        Console.Error.WriteLine("A running copy does not report, or another copy still does. Check the names, then run this again.");
        return 1;
    }

    private static async Task<bool> BothReportAsync(NpgsqlDataSource dataSource, string[] running)
    {
        await using var command = dataSource.CreateCommand(RunningSql);
        command.Parameters.AddWithValue(running);
        return await command.ExecuteScalarAsync() is true;
    }

    /// <summary>Returns how many other copies still report.</summary>
    private static async Task<long> RetireSilentAsync(NpgsqlDataSource dataSource, string[] running, string actor)
    {
        await using var command = dataSource.CreateCommand(RetireSql);
        command.Parameters.AddWithValue(running);
        command.Parameters.AddWithValue(actor);
        await using var reader = await command.ExecuteReaderAsync();
        await reader.ReadAsync();
        Console.WriteLine($"Removed {reader.GetInt64(0)} old copies.");
        return reader.GetInt64(1);
    }
}
