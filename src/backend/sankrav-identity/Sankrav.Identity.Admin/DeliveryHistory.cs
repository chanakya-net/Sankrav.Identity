using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record HistoryRequest(string Product, long? Before = null);
internal sealed record ReplayReview(string Product, long From, long To);

internal static class DeliveryHistory
{
    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/operations/summary", SummaryAsync).RequireGrant("events.read");
        api.MapPost("/events/history", HistoryAsync).RequireGrant("events.read");
        api.MapPost("/events/replay-review", ReviewAsync).RequireGrant("events.manage");
    }

    private static async Task<IResult> SummaryAsync(
        OperatorContext actor, NpgsqlDataSource db, IConfiguration config, IHostEnvironment host, TimeProvider clock, CancellationToken ct)
    {
        if (!actor.Global)
        {
            return Results.StatusCode(403);
        }
        var sample = await ServiceObservations.ReadAsync(config["Operations:SnapshotPath"], host.EnvironmentName, clock, ct);
        await using var cmd = db.CreateCommand("""
            SELECT statement_timestamp(),count(*) FILTER (WHERE status IN ('pending','in_progress')),
                min(occurred_at_utc) FILTER (WHERE status IN ('pending','in_progress')),
                count(*) FILTER (WHERE status='quarantined'),
                (SELECT min(created_at) FROM identity_cases WHERE state IN ('pending','review','blocked','approved'))
            FROM identity_event_outbox WHERE status IN ('pending','in_progress','quarantined')
            """);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        return Results.Ok(new
        {
            source = "PostgreSQL",
            environment = host.EnvironmentName,
            sample,
            observed = reader.GetDateTime(0),
            pending = reader.GetInt64(1),
            oldestPending = reader.IsDBNull(2) ? (DateTime?)null : reader.GetDateTime(2),
            quarantined = reader.GetInt64(3),
            oldestCase = reader.IsDBNull(4) ? (DateTime?)null : reader.GetDateTime(4)
        });
    }

    private static async Task<IResult> HistoryAsync(HistoryRequest input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.CanAccessProduct(input.Product) || input.Before <= 0)
        {
            return Results.BadRequest();
        }
        await using var cmd = db.CreateCommand("""
            SELECT o.id,o.stream_position,o.event_type,o.occurred_at_utc,o.status,o.attempts,
                o.event_delivered_at_utc,a.applied_at,o.lease_expires_at_utc,o.delivered_at_utc
            FROM identity_event_outbox o
            LEFT JOIN identity_event_applications a ON a.product=o.product AND a.event_id=o.id
            WHERE o.product=$1 AND o.stream_position<$2 ORDER BY o.stream_position DESC LIMIT 51
            """);
        cmd.Parameters.AddWithValue(input.Product);
        cmd.Parameters.AddWithValue(input.Before ?? long.MaxValue);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        long? next = null;
        while (await reader.ReadAsync(ct))
        {
            if (items.Count == 50)
            {
                return Results.Ok(new { items, next });
            }
            next = reader.GetInt64(1);
            items.Add(new
            {
                id = reader.GetGuid(0),
                position = next,
                type = reader.GetString(2),
                occurred = reader.GetDateTime(3),
                state = reader.GetString(4),
                attempts = reader.GetInt32(5),
                received = reader.IsDBNull(6) ? (DateTime?)null : reader.GetDateTime(6),
                applied = reader.IsDBNull(7) ? (DateTime?)null : reader.GetDateTime(7),
                leaseUntil = reader.IsDBNull(8) ? (DateTime?)null : reader.GetDateTime(8),
                completed = reader.IsDBNull(9) ? (DateTime?)null : reader.GetDateTime(9)
            });
        }
        return Results.Ok(new { items });
    }

    private static async Task<IResult> ReviewAsync(ReplayReview input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("events.read")
            || input.From < 1 || input.To < input.From || input.To - input.From >= 500)
        {
            return Results.BadRequest();
        }
        await using var cmd = db.CreateCommand("""
            SELECT count(*) FROM identity_event_outbox
            WHERE product=$1 AND stream_position BETWEEN $2 AND $3 AND status IN ('delivered','quarantined')
              AND lease_id IS NULL AND origin_product IS DISTINCT FROM product
            """);
        cmd.Parameters.AddWithValue(input.Product);
        cmd.Parameters.AddWithValue(input.From);
        cmd.Parameters.AddWithValue(input.To);
        var eligible = (long)(await cmd.ExecuteScalarAsync(ct))!;
        return Results.Ok(new { eligible, complete = eligible == input.To - input.From + 1 });
    }
}
