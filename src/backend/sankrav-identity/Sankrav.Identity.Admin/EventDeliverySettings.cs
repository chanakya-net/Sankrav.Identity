using System.Globalization;
using System.Text.Json.Serialization;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record DeliverySettingChange(
    Guid OperationId,
    long ExpectedVersion,
    [property: JsonNumberHandling(JsonNumberHandling.Strict)] int IdleFallbackMinutes,
    string Reason)
{
    internal string Intent => OperatorContext.CommandIntent(
        "settings",
        "event-delivery",
        ExpectedVersion.ToString(CultureInfo.InvariantCulture),
        IdleFallbackMinutes.ToString(CultureInfo.InvariantCulture),
        Reason);
}

internal static class EventDeliverySettings
{
    private const string Grant = "settings.manage";
    private const string Action = "settings.event-delivery";
    private const string Path = "/settings/event-delivery";

    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet(Path, ReadAsync).RequireGrant("settings.read");
        api.MapPut(Path, ChangeAsync).RequireGrant(Grant);
    }

    private static async Task<IResult> ReadAsync(
        OperatorContext actor, NpgsqlDataSource db, IHostEnvironment host, IConfiguration config, CancellationToken ct)
    {
        if (!actor.Global)
        {
            return Results.StatusCode(403);
        }

        await using var command = db.CreateCommand("""
            WITH workers AS (
                SELECT instance FROM public.identity_registry_observations WHERE kind = 'worker'
                UNION
                SELECT instance FROM public.identity_delivery_observation
            )
            SELECT s.version, s.idle_fallback_minutes, s.changed_at, members.instance, coalesce(w.version, 0), w.observed_at,
                   coalesce(w.observed_at > statement_timestamp() - interval '30 seconds' AND w.version = s.version, false)
            FROM (SELECT * FROM public.identity_delivery_setting ORDER BY version DESC LIMIT 1) s
            LEFT JOIN workers members ON TRUE
            LEFT JOIN public.identity_delivery_observation w ON w.instance = members.instance
            ORDER BY members.instance
            """);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return Results.StatusCode(503);
        }

        var version = reader.GetInt64(0);
        var idleFallbackMinutes = reader.GetInt32(1);
        var changedAt = reader.GetFieldValue<DateTimeOffset>(2);
        var workers = new List<object>();
        var applied = 0;
        do
        {
            if (!reader.IsDBNull(3))
            {
                var current = reader.GetBoolean(6);
                applied += current ? 1 : 0;
                workers.Add(new
                {
                    instance = reader.GetString(3),
                    version = reader.GetInt64(4),
                    observedAt = reader.IsDBNull(5) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(5),
                    current
                });
            }
        }
        while (await reader.ReadAsync(ct));

        var expected = Math.Max(1, Math.Max(workers.Count, config.GetValue("Publishing:WorkerCount", 1)));
        return Results.Ok(new
        {
            environment = host.EnvironmentName,
            version,
            idleFallbackMinutes,
            defaultMinutes = 10,
            changedAt,
            workers,
            applied,
            expected
        });
    }

    private static async Task<IResult> ChangeAsync(
        DeliverySettingChange change, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!actor.Global || !actor.Grants.Contains("settings.read", StringComparer.Ordinal))
        {
            return Results.StatusCode(403);
        }

        if (change.IdleFallbackMinutes < 1 || change.ExpectedVersion is < 1 or long.MaxValue
            || change.OperationId == Guid.Empty || !OperatorContext.ValidReason(change.Reason))
        {
            return Results.BadRequest();
        }

        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, Grant, ct))
        {
            return Results.StatusCode(403);
        }

        var prior = await OperatorReceipt.ReserveAsync(conn, actor, change.OperationId, Action, change.Intent, ct);
        if (prior is not null)
        {
            return prior;
        }

        if (!await actor.LockProofAsync(conn, Grant, change.OperationId, change.Intent, ct))
        {
            return Results.StatusCode(403);
        }

        // The unique successor version serializes concurrent writers. The notification
        // becomes visible only if the setting, proof, receipt and audit all commit.
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH previous AS (
                SELECT version, idle_fallback_minutes FROM public.identity_delivery_setting ORDER BY version DESC LIMIT 1
            ), saved AS (
                INSERT INTO public.identity_delivery_setting(version, idle_fallback_minutes)
                SELECT version + 1, $2 FROM previous WHERE version = $1 AND idle_fallback_minutes <> $2
                ON CONFLICT DO NOTHING RETURNING version
            )
            SELECT idle_fallback_minutes, pg_notify('identity_delivery_setting_changed','') FROM previous, saved
            """;
        cmd.Parameters.AddWithValue(change.ExpectedVersion);
        cmd.Parameters.AddWithValue(change.IdleFallbackMinutes);
        if (await cmd.ExecuteScalarAsync(ct) is not int previous)
        {
            return Results.Conflict();
        }

        var detail = $"{previous} -> {change.IdleFallbackMinutes} minutes {change.OperationId:D} {change.Reason.Trim()}";
        await OperatorAudit.WriteAsync(conn, actor.Name, Action, detail, ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { change.OperationId });
    }
}
