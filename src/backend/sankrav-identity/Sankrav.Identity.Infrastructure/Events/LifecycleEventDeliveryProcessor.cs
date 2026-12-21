using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Events;

public sealed class LifecycleEventDeliveryProcessor(
    NpgsqlDataSource database,
    EventHttpDispatcher dispatcher,
    IOptions<SessionsEventsOptions> options,
    TimeProvider clock,
    ILogger<LifecycleEventDeliveryProcessor> logger)
{
    private static readonly Action<ILogger, string, double, long, Exception?> LogLagAlert =
        LoggerMessage.Define<string, double, long>(
            LogLevel.Warning,
            new EventId(2010, "EventDeliveryLagAlert"),
            "Event outbox lag alert for product {Product}: oldest event {OldestAgeSeconds:F1}s ({PendingCount} pending).");

    private static readonly Action<ILogger, string, int, string, Exception?> LogProductDeliveryOutcome =
        LoggerMessage.Define<string, int, string>(
            LogLevel.Information,
            new EventId(2011, "EventDeliveryProductOutcome"),
            "Event delivery batch for product {Product} ({EventCount} events) completed with outcome {Outcome}.");

    private static readonly Action<ILogger, string, long, Exception?> LogQuarantineAlert =
        LoggerMessage.Define<string, long>(
            LogLevel.Error,
            new EventId(2013, "EventDeliveryQuarantineAlert"),
            "Event outbox quarantine alert for product {Product}: {QuarantinedCount} quarantined events require attention.");

    private static readonly Action<ILogger, string, string, int, string, Exception?> LogDeliveryEscalated =
        LoggerMessage.Define<string, string, int, string>(
            LogLevel.Warning,
            new EventId(2014, "EventDeliveryEscalated"),
            "Event delivery escalated for product {Product} event {EventType} after {Attempts} consecutive failures ({ErrorCode}).");

    public const string ClaimBatchSql = EventDeliverySql.ClaimBatchSql;
    public const string RecordResultsSql = EventDeliverySql.RecordResultsSql;
    public const string CleanupSql = EventDeliverySql.CleanupSql;
    public const string ReconcilePausedLogoutsSql = EventDeliverySql.ReconcilePausedLogoutsSql;
    private const string RenewLeaseAndSaveProgressSql = EventDeliverySql.RenewLeaseAndSaveProgressSql;
    private const string LagCheckSql = EventDeliverySql.LagCheckSql;

    private readonly ConcurrentDictionary<string, int> _inFlightPerProduct = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _inFlightStandardPerProduct = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _inFlightRetryPerProduct = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, Task> _inFlightTasks = new();

    public async Task<int> ProcessBatchAsync(CancellationToken cancellationToken)
    {
        var (leaseId, byProduct, claimedCount) = await ClaimGroupedAsync(cancellationToken);
        if (claimedCount == 0)
        {
            return 0;
        }

        var tasks = new Task<OutboxRowOutcome[]>[byProduct.Length];
        for (var i = 0; i < byProduct.Length; i++)
        {
            tasks[i] = DispatchProductBatchAsync(leaseId, byProduct[i], cancellationToken);
        }

        var outcomeGroups = await Task.WhenAll(tasks);
        var allOutcomes = outcomeGroups.SelectMany(g => g).ToArray();
        if (allOutcomes.Length > 0)
        {
            await RecordResultsAsync(leaseId, allOutcomes, cancellationToken);
        }

        return claimedCount;
    }

    public async Task<int> StartBackgroundBatchAsync(
        CancellationToken cancellationToken,
        Action? onProductCompleted = null)
    {
        var (leaseId, byProduct, claimedCount) = await ClaimGroupedAsync(cancellationToken);
        if (claimedCount == 0)
        {
            return 0;
        }

        for (var i = 0; i < byProduct.Length; i++)
        {
            var group = byProduct[i];
            var product = group[0].Product;
            TrackSlotEnter(product, IsStandardBatch(group), HasLogoutRetry(group));
            var taskId = Guid.NewGuid();
            var task = RunIsolatedProductDispatchAsync(taskId, leaseId, product, group, onProductCompleted, cancellationToken);
            _inFlightTasks[taskId] = task;
        }

        return claimedCount;
    }

    public async Task DrainInFlightAsync(CancellationToken cancellationToken)
    {
        var pending = _inFlightTasks.Values.ToArray();
        if (pending.Length == 0)
        {
            return;
        }

        try
        {
            await Task.WhenAll(pending).WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // Shutdown deadline elapsed.
        }
    }

    public async Task<OutboxCleanupOutcome> CleanupExpiredAsync(CancellationToken cancellationToken)
    {
        var cfg = options.Value;
        var now = clock.GetUtcNow();
        var retentionDays = Math.Max(cfg.DeliveredOutboxRetentionDays, (int)Math.Ceiling(cfg.TombstoneRetention.TotalDays));
        await using var cmd = database.CreateCommand(CleanupSql);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("outbox_cutoff", now.AddDays(-Math.Max(1, retentionDays)));
        cmd.Parameters.AddWithValue("chunk_size", Math.Clamp(cfg.CleanupChunkSize, 1, 2000));
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        await reader.ReadAsync(cancellationToken);
        return new OutboxCleanupOutcome(reader.GetInt32(0), reader.GetInt32(1));
    }

    public async Task<int> ReconcilePausedLogoutsAsync(CancellationToken cancellationToken)
    {
        await using var cmd = database.CreateCommand(ReconcilePausedLogoutsSql);
        cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
        var promoted = await cmd.ExecuteNonQueryAsync(cancellationToken);
        if (promoted > 0)
        {
            dispatcher.InvalidateEndpoints();
        }

        return promoted;
    }

    public async Task<IReadOnlyList<EventLagSnapshot>> CheckLagAndAlertAsync(CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var threshold = Math.Max(1, options.Value.LagAlertAfterSeconds);
        await using var cmd = database.CreateCommand(LagCheckSql);
        cmd.Parameters.AddWithValue("now", now);
        var results = new List<EventLagSnapshot>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var product = reader.GetString(0);
            var oldestAge = Math.Max(0.0, reader.GetDouble(1));
            var pendingCount = reader.GetInt64(2);
            var quarantinedCount = reader.GetInt64(3);
            results.Add(new EventLagSnapshot(product, oldestAge, pendingCount, quarantinedCount));
            if (pendingCount > 0 && oldestAge > threshold)
            {
                IdentityTelemetry.EventLagAlertCounter.Add(1, new KeyValuePair<string, object?>("product", product));
                LogLagAlert(logger, product, oldestAge, pendingCount, null);
            }

            if (quarantinedCount > 0)
            {
                IdentityTelemetry.EventQuarantineAlertCounter.Add(1, new KeyValuePair<string, object?>("product", product));
                LogQuarantineAlert(logger, product, quarantinedCount, null);
            }
        }

        return results;
    }

    private async Task<(Guid LeaseId, OutboxEventRow[][] ByProduct, int Count)> ClaimGroupedAsync(
        CancellationToken cancellationToken)
    {
        var cfg = options.Value;
        var now = clock.GetUtcNow();
        var leaseId = Guid.NewGuid();
        var batchSize = Math.Clamp(cfg.DeliveryBatchLimit, 1, Profile.DeliveryLimit);
        var maxTotal = Math.Max(1, cfg.MaxInFlightPerProduct);
        var maxStandard = maxTotal >= 2 ? maxTotal - 1 : 1;
        var maxRetry = Math.Max(1, maxStandard - 1);
        var busyAll = _inFlightPerProduct.Where(kv => kv.Value >= maxTotal).Select(kv => kv.Key).ToArray();
        var busyStandard = _inFlightStandardPerProduct.Where(kv => kv.Value >= maxStandard).Select(kv => kv.Key).ToArray();
        var busyRetry = _inFlightRetryPerProduct.Where(kv => kv.Value >= maxRetry).Select(kv => kv.Key).ToArray();

        var claimed = await ClaimRowsAsync(now, leaseId, batchSize, (busyAll, busyStandard, busyRetry), cancellationToken);
        if (claimed.Count == 0)
        {
            return (leaseId, [], 0);
        }

        var byProduct = claimed
            .GroupBy(r => r.Product, StringComparer.Ordinal)
            .Select(g => g.OrderBy(r => r.Priority).ThenBy(r => r.StreamPosition).ToArray())
            .ToArray();
        return (leaseId, byProduct, claimed.Count);
    }

    private async Task RunIsolatedProductDispatchAsync(
        Guid taskId,
        Guid leaseId,
        string product,
        OutboxEventRow[] rows,
        Action? onProductCompleted,
        CancellationToken cancellationToken)
    {
        try
        {
            var dispatch = await dispatcher.DispatchAsync(
                product,
                rows,
                clock.GetUtcNow(),
                cancellationToken,
                CreateProgressCallbacks(leaseId, product));
            var outcomes = FinalizeOutcomes(product, rows, dispatch);
            if (outcomes.Length > 0)
            {
                await RecordResultsAsync(leaseId, outcomes, cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Lease will expire cleanly on shutdown.
        }
        catch (Exception ex) when (ex is NpgsqlException or HttpRequestException or IOException or TimeoutException)
        {
            LogProductDeliveryOutcome(logger, product, rows.Length, ex.GetType().Name, null);
        }
        finally
        {
            TrackSlotExit(product, IsStandardBatch(rows), HasLogoutRetry(rows));
            _inFlightTasks.TryRemove(taskId, out _);
            onProductCompleted?.Invoke();
        }
    }

    private async Task<List<OutboxEventRow>> ClaimRowsAsync(
        DateTimeOffset now,
        Guid leaseId,
        int batchSize,
        (string[] All, string[] Standard, string[] Retry) busy,
        CancellationToken cancellationToken)
    {
        var leaseDuration = TimeSpan.FromSeconds(Math.Max(10, options.Value.LeaseDurationSeconds));
        await using var cmd = database.CreateCommand(ClaimBatchSql);
        BindScheduleTime(cmd, now);
        cmd.Parameters.AddWithValue("lease_id", leaseId);
        cmd.Parameters.AddWithValue("lease_duration", leaseDuration);
        cmd.Parameters.AddWithValue("batch_size", batchSize);
        cmd.Parameters.Add(new NpgsqlParameter("busy_products", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = busy.All });
        cmd.Parameters.Add(new NpgsqlParameter("busy_standard_products", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = busy.Standard });
        cmd.Parameters.Add(new NpgsqlParameter("busy_retry_products", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = busy.Retry });

        var list = new List<OutboxEventRow>(Math.Min(batchSize, 64));
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(new OutboxEventRow(
                reader.GetGuid(0), reader.GetString(1), reader.GetInt64(2), reader.GetGuid(3),
                reader.GetString(4), reader.GetFieldValue<DateTimeOffset>(5), reader.GetInt32(6),
                reader.GetString(7), reader.GetInt16(8),
                reader.IsDBNull(9) ? null : reader.GetString(9),
                reader.IsDBNull(10) ? null : reader.GetString(10),
                reader.IsDBNull(11) ? null : reader.GetString(11),
                reader.GetInt32(12),
                reader.IsDBNull(13) ? null : reader.GetFieldValue<string[]>(13),
                reader.GetBoolean(14),
                reader.IsDBNull(15) ? null : reader.GetFieldValue<string[]>(15)));
        }

        return list;
    }

    private async Task<OutboxRowOutcome[]> DispatchProductBatchAsync(
        Guid leaseId,
        OutboxEventRow[] rows,
        CancellationToken cancellationToken)
    {
        var product = rows[0].Product;
        var isStandard = IsStandardBatch(rows);
        var hasRetry = HasLogoutRetry(rows);
        TrackSlotEnter(product, isStandard, hasRetry);
        try
        {
            var dispatch = await dispatcher.DispatchAsync(
                product,
                rows,
                clock.GetUtcNow(),
                cancellationToken,
                CreateProgressCallbacks(leaseId, product));
            return FinalizeOutcomes(product, rows, dispatch);
        }
        finally
        {
            TrackSlotExit(product, isStandard, hasRetry);
        }
    }

    private DispatchProgressCallbacks CreateProgressCallbacks(Guid leaseId, string product) =>
        new(
            (ackedIds, ct) => RenewLeaseAndSaveProgressAsync(leaseId, ackedIds, ct),
            (urgentRows, urgentDispatch, ct) => RecordUrgentFinalizedAsync(leaseId, product, urgentRows, urgentDispatch, ct));

    private async Task RecordUrgentFinalizedAsync(
        Guid leaseId,
        string product,
        OutboxEventRow[] urgentRows,
        ProductDispatchResult urgentDispatch,
        CancellationToken cancellationToken)
    {
        var outcomes = FinalizeOutcomes(product, urgentRows, urgentDispatch);
        if (outcomes.Length > 0)
        {
            await RecordResultsAsync(leaseId, outcomes, cancellationToken);
        }

        await RenewLeaseAndSaveProgressAsync(leaseId, [], cancellationToken);
    }

    private static bool IsStandardBatch(OutboxEventRow[] rows) =>
        rows.Any(r => r.Priority > LifecycleEventTypes.RevocationPriority || r.EventAlreadyDelivered);

    private static bool HasLogoutRetry(OutboxEventRow[] rows) =>
        rows.Any(static r => r.EventAlreadyDelivered);

    private void TrackSlotEnter(string product, bool isStandard, bool hasRetry)
    {
        _inFlightPerProduct.AddOrUpdate(product, 1, static (_, c) => c + 1);
        if (isStandard)
        {
            _inFlightStandardPerProduct.AddOrUpdate(product, 1, static (_, c) => c + 1);
        }

        if (hasRetry)
        {
            _inFlightRetryPerProduct.AddOrUpdate(product, 1, static (_, c) => c + 1);
        }
    }

    private void TrackSlotExit(string product, bool isStandard, bool hasRetry)
    {
        _inFlightPerProduct.AddOrUpdate(product, 0, static (_, c) => Math.Max(0, c - 1));
        if (isStandard)
        {
            _inFlightStandardPerProduct.AddOrUpdate(product, 0, static (_, c) => Math.Max(0, c - 1));
        }

        if (hasRetry)
        {
            _inFlightRetryPerProduct.AddOrUpdate(product, 0, static (_, c) => Math.Max(0, c - 1));
        }
    }

    private async Task RenewLeaseAndSaveProgressAsync(
        Guid leaseId,
        IReadOnlyCollection<Guid> ackedIds,
        CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var leaseDuration = TimeSpan.FromSeconds(Math.Max(10, options.Value.LeaseDurationSeconds));
        await using var cmd = database.CreateCommand(RenewLeaseAndSaveProgressSql);
        cmd.Parameters.AddWithValue("lease_id", leaseId);
        BindScheduleTime(cmd, now);
        cmd.Parameters.AddWithValue("lease_duration", leaseDuration);
        cmd.Parameters.Add(new NpgsqlParameter("acked_ids", NpgsqlDbType.Array | NpgsqlDbType.Uuid)
        {
            Value = ackedIds.Count == 0 ? Array.Empty<Guid>() : [.. ackedIds],
        });
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    private OutboxRowOutcome[] FinalizeOutcomes(
        string product,
        OutboxEventRow[] rows,
        ProductDispatchResult dispatch)
    {
        var now = clock.GetUtcNow();
        var cfg = options.Value;
        var escalationAt = Math.Max(1, cfg.FailureEscalationThreshold);
        var results = new List<OutboxRowOutcome>(rows.Length);
        var deliveredCount = 0;

        for (var i = 0; i < rows.Length; i++)
        {
            var row = rows[i];
            if (dispatch.AlreadyFinalizedIds is not null && dispatch.AlreadyFinalizedIds.Contains(row.Id))
            {
                continue;
            }

            var acked = dispatch.AcknowledgedIds.Contains(row.Id);
            var logoutPaused = dispatch.LogoutPausedIds.Contains(row.Id);
            var logoutFailed = dispatch.LogoutFailedIds.Contains(row.Id);
            string? deliveredJson = dispatch.DeliveredLogoutClients is not null
                && dispatch.DeliveredLogoutClients.TryGetValue(row.Id, out var deliveredClients)
                ? JsonSerializer.Serialize(deliveredClients, EventDeliveryJsonContext.Default.StringArray)
                : null;

            if (acked && !logoutPaused && !logoutFailed)
            {
                deliveredCount++;
                LogoutWorkPlanner.RecordDeliveredMetrics(product, row, now);
                results.Add(new OutboxRowOutcome(row.Id, "delivered", now, now, now, null, deliveredJson));
                continue;
            }

            if (acked && !logoutFailed && logoutPaused)
            {
                results.Add(new OutboxRowOutcome(row.Id, "logout_paused", now, now, null, "client_logout_paused", deliveredJson));
                continue;
            }

            if (dispatch.PermanentFailureIds.Contains(row.Id))
            {
                var err = dispatch.PerRowErrors.GetValueOrDefault(row.Id) ?? dispatch.ErrorCode ?? "permanent_failure";
                LogoutWorkPlanner.RecordEventCounter(IdentityTelemetry.EventQuarantinedCounter, product, row.EventType);
                LogQuarantineAlert(logger, product, 1, null);
                results.Add(new OutboxRowOutcome(row.Id, "quarantined", now, null, null, err, null));
                continue;
            }

            var failReason = LogoutWorkPlanner.ResolveTransientError(row, acked, logoutPaused, logoutFailed, dispatch);
            if (row.Attempts >= escalationAt)
            {
                LogoutWorkPlanner.RecordEventCounter(IdentityTelemetry.EventEscalationCounter, product, row.EventType);
                LogDeliveryEscalated(logger, product, row.EventType, row.Attempts, failReason, null);
            }

            var delay = RetryBackoffPolicy.ComputeDelay(
                row.Attempts, cfg.RetryInitialSeconds, cfg.RetryMaximumSeconds, LogoutWorkPlanner.NextJitterSample());
            LogoutWorkPlanner.RecordEventCounter(IdentityTelemetry.EventRetryCounter, product, row.EventType);
            results.Add(new OutboxRowOutcome(row.Id, "pending", now.Add(delay), acked ? now : null, null, failReason, deliveredJson));
        }

        if (results.Count > 0)
        {
            LogProductDeliveryOutcome(
                logger, product, results.Count, deliveredCount == results.Count ? "delivered" : dispatch.ErrorCode ?? "partial", null);
        }

        return [.. results];
    }

    private async Task RecordResultsAsync(
        Guid leaseId,
        OutboxRowOutcome[] outcomes,
        CancellationToken cancellationToken)
    {
        var count = outcomes.Length;
        var ids = new Guid[count];
        var statuses = new string[count];
        var retryDelays = new TimeSpan[count];
        var now = clock.GetUtcNow();
        var eventDeliveredAt = new DateTimeOffset?[count];
        var deliveredAt = new DateTimeOffset?[count];
        var errors = new string?[count];
        var logoutDeliveredJson = new string?[count];

        for (var i = 0; i < count; i++)
        {
            ids[i] = outcomes[i].Id;
            statuses[i] = outcomes[i].Status;
            retryDelays[i] = outcomes[i].NextAttemptAtUtc > now ? outcomes[i].NextAttemptAtUtc - now : TimeSpan.Zero;
            eventDeliveredAt[i] = outcomes[i].EventDeliveredAtUtc;
            deliveredAt[i] = outcomes[i].DeliveredAtUtc;
            errors[i] = outcomes[i].ErrorCode;
            logoutDeliveredJson[i] = outcomes[i].LogoutDeliveredJson;
        }

        await using var cmd = database.CreateCommand(RecordResultsSql);
        cmd.Parameters.AddWithValue("lease_id", leaseId);
        cmd.Parameters.Add(new NpgsqlParameter("ids", NpgsqlDbType.Array | NpgsqlDbType.Uuid) { Value = ids });
        cmd.Parameters.Add(new NpgsqlParameter("statuses", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = statuses });
        BindScheduleTime(cmd, now);
        cmd.Parameters.Add(new NpgsqlParameter("retry_delays", NpgsqlDbType.Array | NpgsqlDbType.Interval) { Value = retryDelays });
        cmd.Parameters.Add(
            new NpgsqlParameter("event_delivered_at", NpgsqlDbType.Array | NpgsqlDbType.TimestampTz) { Value = eventDeliveredAt });
        cmd.Parameters.Add(new NpgsqlParameter("delivered_at", NpgsqlDbType.Array | NpgsqlDbType.TimestampTz) { Value = deliveredAt });
        cmd.Parameters.Add(new NpgsqlParameter("errors", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = errors });
        cmd.Parameters.Add(
            new NpgsqlParameter("logout_delivered_json", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = logoutDeliveredJson });
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    // Live replicas share the database clock. An explicitly supplied logical clock
    // must drive both the due comparison and the writes in that time domain.
    private void BindScheduleTime(NpgsqlCommand cmd, DateTimeOffset now) =>
        cmd.Parameters.AddWithValue("now", NpgsqlDbType.TimestampTz, clock == TimeProvider.System ? DBNull.Value : now);
}
