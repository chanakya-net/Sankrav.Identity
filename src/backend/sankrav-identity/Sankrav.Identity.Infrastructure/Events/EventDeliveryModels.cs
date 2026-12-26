using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Events;

public sealed record EventLagSnapshot(
    string Product,
    double OldestAgeSeconds,
    long PendingCount,
    long QuarantinedCount = 0);

public sealed record OutboxCleanupOutcome(int DeletedTombstones, int DeletedOutboxRows);

public sealed record EventDeliveryReceiptPayload(string[]? AcknowledgedIds);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, AllowDuplicateProperties = false)]
[JsonSerializable(typeof(EventDeliveryReceiptPayload))]
[JsonSerializable(typeof(string[]))]
internal sealed partial class EventDeliveryJsonContext : JsonSerializerContext;

public sealed record DispatchProgressCallbacks(
    Func<IReadOnlyCollection<Guid>, CancellationToken, Task>? OnLeaseProgressAsync = null,
    Func<OutboxEventRow[], ProductDispatchResult, CancellationToken, Task>? OnUrgentFinalizedAsync = null);

public sealed record ProductDispatchResult(
    HashSet<Guid> AcknowledgedIds,
    HashSet<Guid> PermanentFailureIds,
    HashSet<Guid> LogoutFailedIds,
    HashSet<Guid> LogoutPausedIds,
    Dictionary<Guid, string> PerRowErrors,
    string? ErrorCode,
    Dictionary<Guid, string[]>? DeliveredLogoutClients = null,
    HashSet<Guid>? AlreadyFinalizedIds = null)
{
    public static ProductDispatchResult Transient(string errorCode) =>
        new([], [], [], [], [], errorCode);
}

internal sealed record LogoutDispatchOutcome(
    HashSet<Guid> FailedIds,
    HashSet<Guid> PausedIds,
    Dictionary<Guid, string[]> DeliveredClients)
{
    public static LogoutDispatchOutcome Empty { get; } = new([], [], []);

    public static LogoutDispatchOutcome Merge(LogoutDispatchOutcome first, LogoutDispatchOutcome second)
    {
        if (first.FailedIds.Count == 0 && first.PausedIds.Count == 0 && first.DeliveredClients.Count == 0)
        {
            return second;
        }

        if (second.FailedIds.Count == 0 && second.PausedIds.Count == 0 && second.DeliveredClients.Count == 0)
        {
            return first;
        }

        var failed = new HashSet<Guid>(first.FailedIds);
        failed.UnionWith(second.FailedIds);
        var paused = new HashSet<Guid>(first.PausedIds);
        paused.UnionWith(second.PausedIds);
        var delivered = new Dictionary<Guid, string[]>(first.DeliveredClients);
        foreach (var (id, clients) in second.DeliveredClients)
        {
            delivered[id] = clients;
        }

        return new LogoutDispatchOutcome(failed, paused, delivered);
    }
}

internal sealed record OutboxRowOutcome(
    Guid Id,
    string Status,
    DateTimeOffset NextAttemptAtUtc,
    DateTimeOffset? EventDeliveredAtUtc,
    DateTimeOffset? DeliveredAtUtc,
    string? ErrorCode,
    string? LogoutDeliveredJson);

internal readonly record struct LogoutWorkKey(string ClientId, bool IsSessionScope, string TargetKey);

internal static class LogoutWorkPlanner
{
    public static void CollectWork(
        string product,
        IReadOnlyList<ClientLogoutTarget> targets,
        OutboxEventRow[] validRows,
        HashSet<Guid> acked,
        HashSet<Guid> pausedIds,
        Dictionary<LogoutWorkKey, (ClientLogoutTarget Target, List<Guid> RowIds)> workItems)
    {
        // First-time logouts take the concurrency slots before retries of endpoints that already failed.
        foreach (var row in validRows.OrderBy(r => r.EventAlreadyDelivered))
        {
            if (!acked.Contains(row.Id)
                || string.IsNullOrEmpty(row.LogoutScope)
                || string.Equals(row.OriginProduct, product, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var isSessionScope = string.Equals(row.LogoutScope, "session", StringComparison.Ordinal);
            var targetKey = isSessionScope ? (row.LogoutSid ?? string.Empty) : row.Actor.ToString("D");
            if (string.IsNullOrEmpty(targetKey))
            {
                continue;
            }

            var matchedTargets = FilterTargetsForRow(targets, row.LogoutClientIds, row.LogoutDeliveredClientIds);
            for (var t = 0; t < matchedTargets.Count; t++)
            {
                var target = matchedTargets[t];
                if (!target.Enabled)
                {
                    pausedIds.Add(row.Id);
                    continue;
                }

                var key = new LogoutWorkKey(target.ClientId, isSessionScope, targetKey);
                if (!workItems.TryGetValue(key, out var entry))
                {
                    entry = (target, new List<Guid>(2));
                    workItems[key] = entry;
                }

                entry.RowIds.Add(row.Id);
            }
        }
    }

    public static List<ClientLogoutTarget> FilterTargetsForRow(
        IReadOnlyList<ClientLogoutTarget> allTargets,
        string[]? explicitClientIds,
        string[]? alreadyDeliveredClientIds)
    {
        var matched = new List<ClientLogoutTarget>(allTargets.Count);
        if (explicitClientIds is { Length: 0 })
        {
            return matched;
        }

        for (var i = 0; i < allTargets.Count; i++)
        {
            var target = allTargets[i];
            if (alreadyDeliveredClientIds is not null
                && Array.Exists(alreadyDeliveredClientIds, id => string.Equals(id, target.ClientId, StringComparison.Ordinal)))
            {
                continue;
            }

            if (explicitClientIds is null
                || Array.Exists(explicitClientIds, id => string.Equals(id, target.ClientId, StringComparison.Ordinal)))
            {
                matched.Add(target);
            }
        }

        return matched;
    }

    public static Dictionary<Guid, string[]> MergeDeliveredClients(
        OutboxEventRow[] validRows,
        ConcurrentBag<(Guid RowId, string ClientId)> succeeded)
    {
        var merged = new Dictionary<Guid, HashSet<string>>();
        foreach (var (rowId, clientId) in succeeded)
        {
            if (!merged.TryGetValue(rowId, out var set))
            {
                set = [with(StringComparer.Ordinal)];
                merged[rowId] = set;
            }

            set.Add(clientId);
        }

        if (merged.Count == 0)
        {
            return [];
        }

        for (var i = 0; i < validRows.Length; i++)
        {
            var existing = validRows[i].LogoutDeliveredClientIds;
            if (existing is not null && merged.TryGetValue(validRows[i].Id, out var set))
            {
                for (var j = 0; j < existing.Length; j++)
                {
                    set.Add(existing[j]);
                }
            }
        }

        var result = new Dictionary<Guid, string[]>(merged.Count);
        foreach (var (rowId, set) in merged)
        {
            var arr = set.ToArray();
            Array.Sort(arr, StringComparer.Ordinal);
            result[rowId] = arr;
        }

        return result;
    }

    public static OutboxEventRow[] FilterValidPayloadRows(
        OutboxEventRow[] rows,
        HashSet<Guid> permanentIds,
        Dictionary<Guid, string> perRowErrors)
    {
        var valid = new List<OutboxEventRow>(rows.Length);
        for (var i = 0; i < rows.Length; i++)
        {
            var row = rows[i];
            if (Encoding.UTF8.GetByteCount(row.PayloadJson) > Profile.PayloadBytes)
            {
                permanentIds.Add(row.Id);
                perRowErrors[row.Id] = "payload_too_large";
                continue;
            }

            valid.Add(row);
        }

        return [.. valid];
    }

    public static HashSet<Guid> TryParseReceipt(string body)
    {
        var set = new HashSet<Guid>();
        if (string.IsNullOrWhiteSpace(body))
        {
            return set;
        }

        try
        {
            var payload = JsonSerializer.Deserialize(body, EventDeliveryJsonContext.Default.EventDeliveryReceiptPayload);
            foreach (var raw in payload?.AcknowledgedIds ?? [])
            {
                if (raw is null)
                {
                    return [];
                }
                if (Guid.TryParse(raw, out var id))
                {
                    set.Add(id);
                }
            }
        }
        catch (JsonException)
        {
            // Malformed acknowledgement body treated as unacknowledged so worker retries safely.
        }

        return set;
    }

    public static string ResolveTransientError(
        OutboxEventRow row,
        bool acked,
        bool logoutPaused,
        bool logoutFailed,
        ProductDispatchResult dispatch)
    {
        if (logoutFailed && acked)
        {
            return "logout_delivery_failed";
        }

        if (logoutPaused)
        {
            return "client_logout_paused";
        }

        return dispatch.PerRowErrors.GetValueOrDefault(row.Id) ?? dispatch.ErrorCode ?? "delivery_failed";
    }

    public static void RecordEventCounter(Counter<long> counter, string product, string eventType) =>
        counter.Add(
            1,
            new KeyValuePair<string, object?>("product", product),
            new KeyValuePair<string, object?>("event_type", eventType));

    public static void RecordDeliveredMetrics(string product, OutboxEventRow row, DateTimeOffset now)
    {
        var delayMs = Math.Max(0.0, (now - row.OccurredAtUtc).TotalMilliseconds);
        IdentityTelemetry.EventDeliveryDelayMs.Record(
            delayMs,
            new KeyValuePair<string, object?>("product", product),
            new KeyValuePair<string, object?>("event_type", row.EventType));
        RecordEventCounter(IdentityTelemetry.EventDeliveredCounter, product, row.EventType);
    }

    public static double NextJitterSample() => RandomNumberGenerator.GetInt32(0, 1001) / 1000.0;
}
