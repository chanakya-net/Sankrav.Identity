using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Worker.Services;

public sealed class EventDeliveryWorkerService(
    IServiceProvider services,
    IOptions<SessionsEventsOptions> options,
    TimeProvider clock,
    ILogger<EventDeliveryWorkerService> logger) : BackgroundService
{
    private static readonly Action<ILogger, string, Exception?> LogCycleFailed =
        LoggerMessage.Define<string>(
            LogLevel.Warning,
            new EventId(2012, "EventDeliveryWorkerCycleFailed"),
            "Event delivery worker cycle failed with {ExceptionType}. Will retry.");

    private readonly SemaphoreSlim _wakeSignal = new(0, 1);
    private long _processedCount;
    private int _recheckPausedLogouts;

    public long ProcessedCount => Interlocked.Read(ref _processedCount);

    public void SignalWake()
    {
        if (_wakeSignal.CurrentCount == 0)
        {
            try
            {
                _wakeSignal.Release();
            }
            catch (SemaphoreFullException)
            {
                // Coalesce concurrent wake notifications.
            }
        }
    }

    public async Task<int> RunSingleCycleAsync(CancellationToken cancellationToken)
    {
        var processor = services.GetRequiredService<LifecycleEventDeliveryProcessor>();
        var count = await processor.ProcessBatchAsync(cancellationToken);
        if (count > 0)
        {
            Interlocked.Add(ref _processedCount, count);
        }

        return count;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var listenerTask = ListenForNotificationsAsync(stoppingToken);
        var fallbackInterval = TimeSpan.FromSeconds(Math.Max(1, options.Value.FallbackPollSeconds));
        var cleanupInterval = TimeSpan.FromSeconds(Math.Max(5, options.Value.CleanupIntervalSeconds));
        var recheckInterval = TimeSpan.FromSeconds(Math.Max(1, options.Value.PausedLogoutRecheckSeconds));
        var nextMaintenanceUtc = clock.GetUtcNow().Add(cleanupInterval);
        var nextRecheckUtc = clock.GetUtcNow().Add(recheckInterval);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var shouldRecheck = Interlocked.Exchange(ref _recheckPausedLogouts, 0) == 1
                    || clock.GetUtcNow() >= nextRecheckUtc;
                var processed = await TryRunIterationAsync(nextMaintenanceUtc, shouldRecheck, stoppingToken);
                if (shouldRecheck)
                {
                    nextRecheckUtc = clock.GetUtcNow().Add(recheckInterval);
                }

                if (clock.GetUtcNow() >= nextMaintenanceUtc)
                {
                    nextMaintenanceUtc = clock.GetUtcNow().Add(cleanupInterval);
                }

                if (processed > 0)
                {
                    continue;
                }

                await WaitForWakeOrFallbackAsync(fallbackInterval, stoppingToken);
            }
        }
        finally
        {
            await AwaitListenerQuietlyAsync(listenerTask);
            var processor = services.GetService<LifecycleEventDeliveryProcessor>();
            if (processor is not null)
            {
                await processor.DrainInFlightAsync(CancellationToken.None);
            }
        }
    }

    private async Task<int> TryRunIterationAsync(
        DateTimeOffset nextMaintenanceUtc,
        bool shouldRecheckPausedLogouts,
        CancellationToken stoppingToken)
    {
        try
        {
            var processor = services.GetRequiredService<LifecycleEventDeliveryProcessor>();
            if (shouldRecheckPausedLogouts)
            {
                _ = await processor.ReconcilePausedLogoutsAsync(stoppingToken);
            }

            var processed = await processor.StartBackgroundBatchAsync(stoppingToken, SignalWake);
            if (processed > 0)
            {
                Interlocked.Add(ref _processedCount, processed);
            }

            if (clock.GetUtcNow() >= nextMaintenanceUtc)
            {
                _ = await processor.CleanupExpiredAsync(stoppingToken);
                _ = await processor.CheckLagAndAlertAsync(stoppingToken);
            }

            return processed;
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return 0;
        }
        catch (Exception ex) when (ex is NpgsqlException or HttpRequestException or IOException
            or TimeoutException or InvalidOperationException or OperationCanceledException)
        {
            LogCycleFailed(logger, ex.GetType().Name, null);
            return 0;
        }
    }

    private async Task WaitForWakeOrFallbackAsync(TimeSpan fallbackInterval, CancellationToken stoppingToken)
    {
        try
        {
            await _wakeSignal.WaitAsync(fallbackInterval, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
    }

    private static async Task AwaitListenerQuietlyAsync(Task listenerTask)
    {
        try
        {
            await listenerTask;
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }

    private async Task ListenForNotificationsAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var database = services.GetRequiredService<NpgsqlDataSource>();
                var dispatcher = services.GetRequiredService<EventHttpDispatcher>();
                await using var conn = await database.OpenConnectionAsync(stoppingToken);
                conn.Notification += (_, args) =>
                {
                    if (string.Equals(args.Channel, EventOutboxSql.EventKeyChangedChannel, StringComparison.Ordinal))
                    {
                        dispatcher.InvalidateSigningKeys();
                    }
                    else if (string.Equals(args.Channel, "identity_client_registry_changed", StringComparison.Ordinal)
                             || string.Equals(args.Payload, "control_changed", StringComparison.Ordinal))
                    {
                        dispatcher.InvalidateEndpoints();
                        Volatile.Write(ref _recheckPausedLogouts, 1);
                    }

                    SignalWake();
                };

                const string listenSql =
                    "LISTEN identity_event_outbox_ready; "
                    + "LISTEN identity_event_key_registry_changed; "
                    + "LISTEN identity_client_registry_changed;";
                await using (var cmd = new NpgsqlCommand(listenSql, conn))
                {
                    await cmd.ExecuteNonQueryAsync(stoppingToken);
                }

                // Catch up on any key, control, or outbox changes missed while disconnected.
                dispatcher.InvalidateSigningKeys();
                dispatcher.InvalidateEndpoints();
                Volatile.Write(ref _recheckPausedLogouts, 1);
                SignalWake();

                while (!stoppingToken.IsCancellationRequested)
                {
                    await conn.WaitAsync(stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is NpgsqlException or IOException or TimeoutException or InvalidOperationException)
            {
                LogCycleFailed(logger, ex.GetType().Name, null);
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
            }
        }
    }

    public override void Dispose()
    {
        _wakeSignal.Dispose();
        base.Dispose();
    }
}
