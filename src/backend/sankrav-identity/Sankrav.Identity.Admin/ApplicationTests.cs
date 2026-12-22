using System.Security.Cryptography;
using System.Text;
using Npgsql;

namespace Sankrav.Identity.Admin;

/// <summary>Starts the built-in test sign-in of an activated application and reads its progress.</summary>
internal static class ApplicationTests
{
    private const string Grant = "applications.publish";

    // Publisher opens the application after the test passes, so a passed test is never repeated.
    private const string LockSql = """
        SELECT d.client_id,d.product FROM public.identity_registration_drafts d
        JOIN public.identity_client_registrations r ON r.client_id=d.client_id AND r.active_revision=d.base_revision+1
          AND NOT r.disabled AND NOT r.admission_held
        WHERE d.id=$1 AND d.state IN ('applying','held') AND d.generation IS NOT NULL AND ($2 OR d.product=ANY($3))
          AND NOT EXISTS(SELECT FROM public.identity_application_tests t WHERE t.draft_id=d.id AND t.passed)
        FOR UPDATE OF d
        """;

    private const string StartSql = """
        WITH replaced AS (
          UPDATE public.identity_application_tests SET expires_at=clock_timestamp()
          WHERE draft_id=@draft AND finished_at IS NULL AND expires_at>clock_timestamp()
        )
        INSERT INTO public.identity_application_tests(id,draft_id,client_id,product,requested_by,ticket,created_at,expires_at)
          VALUES (@id,@draft,@client,@product,@actor,@ticket,clock_timestamp(),clock_timestamp()+interval '30 minutes')
        """;

    internal static void Map(RouteGroupBuilder api) =>
        api.MapPost("/registration-drafts/{id:guid}/test-sign-in", StartAsync).RequireGrant(Grant, true);

    private static async Task<IResult> StartAsync(
        Guid id, OperatorContext actor, NpgsqlDataSource db, SetupQueries queries, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, Grant, ct))
        {
            return Results.StatusCode(403);
        }
        if (await LockApplicationAsync(conn, id, actor, ct) is not var (client, product))
        {
            return Results.Conflict();
        }
        var ticket = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = StartSql;
        cmd.Parameters.AddWithValue("id", Guid.NewGuid());
        cmd.Parameters.AddWithValue("draft", id);
        cmd.Parameters.AddWithValue("client", client);
        cmd.Parameters.AddWithValue("product", product);
        cmd.Parameters.AddWithValue("actor", actor.Id);
        cmd.Parameters.AddWithValue("ticket", SHA256.HashData(Encoding.UTF8.GetBytes(ticket)));
        await cmd.ExecuteNonQueryAsync(ct);
        await OperatorAudit.WriteAsync(conn, actor.Name, "applications.test-sign-in", $"{id:D} · {client}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { url = $"{queries.Issuer}/Account/ApplicationTest?ticket={ticket}" });
    }

    private static async Task<(string Client, string Product)?> LockApplicationAsync(
        NpgsqlConnection conn, Guid id, OperatorContext actor, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = LockSql;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? (r.GetString(0), r.GetString(1)) : null;
    }

    internal static async Task<object?> LatestAsync(NpgsqlConnection conn, Guid draft, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT created_at,expires_at,opened_at,signed_in_at,reported_at,linked_at,closed_at,delivered_at,passed,failure,
              finished_at IS NULL AND expires_at>clock_timestamp()
            FROM public.identity_application_tests WHERE draft_id=$1 ORDER BY created_at DESC,id LIMIT 1
            """;
        cmd.Parameters.AddWithValue(draft);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return null;
        }
        return new
        {
            createdAt = r.GetDateTime(0),
            expiresAt = r.GetDateTime(1),
            opened = !r.IsDBNull(2),
            signedIn = !r.IsDBNull(3),
            reported = !r.IsDBNull(4),
            linked = !r.IsDBNull(5),
            closed = !r.IsDBNull(6),
            delivered = !r.IsDBNull(7),
            passed = r.IsDBNull(8) ? (bool?)null : r.GetBoolean(8),
            failure = r.IsDBNull(9) ? null : r.GetString(9),
            open = r.GetBoolean(10)
        };
    }
}
