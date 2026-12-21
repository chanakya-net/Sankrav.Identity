using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Oidc;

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
    private LifecycleEventDeliveryProcessor? _processor;
    private long _processedCount;
    private static readonly Action<ILogger, string, Exception?> LogSettingFailure =
        LoggerMessage.Define<string>(
            LogLevel.Error,
            new EventId(2015, "DeliverySettingUnavailable"),
            "Delivery setting refresh failed with {ExceptionType}. Keeping last schedule or cold default of 10 minutes.");

    private const int Scan = 1;
    private const int Recheck = 2;
    private const int Setting = 4;
    private const int Deadline = 8;
    private const int Connect = 16;
    private const int Drain = 32;
    private int _requested = Connect | Scan;
    private readonly DeliverySchedule _schedule = new(clock, options.Value);
    private long _lastSettingAcknowledgement = long.MinValue;
    public long SettingVersion => _schedule.Version;

    public string SettingHealth
    {
        get
        {
            var last = Volatile.Read(ref _lastSettingAcknowledgement);
            if (SettingVersion == 0)
            {
                return "unloaded";
            }

            return last == long.MinValue || clock.GetElapsedTime(last) >= TimeSpan.FromSeconds(30)
                ? "degraded" : "healthy";
        }
    }

    public long ProcessedCount => Interlocked.Read(ref _processedCount);

    public void SignalWake() => Request(Scan);

    private void DrainReady() => Request(Drain | Scan);

    private void Request(int reason)
    {
        Interlocked.Or(ref _requested, reason);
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
        var processor = _processor ??= services.GetRequiredService<LifecycleEventDeliveryProcessor>();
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
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var requested = Interlocked.Exchange(ref _requested, 0);
                try
                {
                    await RunIterationAsync(requested, stoppingToken);
                    var wait = _schedule.WaitDuration();
                    if (wait > TimeSpan.Zero)
                    {
                        await _wakeSignal.WaitAsync(wait, stoppingToken);
                    }
                }
                catch (Exception ex) when (!stoppingToken.IsCancellationRequested && Recoverable(ex))
                {
                    LogCycleFailed(logger, ex.GetType().Name, null);
                    Interlocked.Or(ref _requested, requested);
                    await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
        finally
        {
            await AwaitListenerQuietlyAsync(listenerTask);
            if (_processor is { } processor)
            {
                await processor.DrainInFlightAsync(CancellationToken.None);
            }
        }
    }

    private static bool Recoverable(Exception ex) => ex is NpgsqlException or HttpRequestException
        or IOException or TimeoutException or InvalidOperationException or OperationCanceledException;

    private async Task RunIterationAsync(int requested, CancellationToken ct)
    {
        var processor = _processor ??= services.GetRequiredService<LifecycleEventDeliveryProcessor>();
        var database = services.GetRequiredService<NpgsqlDataSource>();
        await RefreshAsync(database, requested, ct);

        if ((requested & Recheck) != 0 || _schedule.RecheckDue)
        {
            if (await processor.ReconcilePausedLogoutsAsync(ct) > 0)
            {
                requested |= Scan;
            }

            _schedule.RecheckCompleted();
        }

        if ((requested & Scan) != 0 || _schedule.ScheduledDue || _schedule.IdleRemaining <= TimeSpan.Zero)
        {
            var reason = (requested & Connect) != 0 ? "connect"
                : (requested & Drain) != 0 ? "drain"
                : (requested & Scan) != 0 ? "notification"
                : _schedule.ScheduledDue ? "scheduled" : "fallback";
            IdentityTelemetry.EventScanCounter.Add(1, new KeyValuePair<string, object?>("reason", reason));
            var processed = await processor.StartBackgroundBatchAsync(ct, DrainReady);
            _schedule.ScanCompleted();
            if (processed > 0)
            {
                Interlocked.Add(ref _processedCount, processed);
                DrainReady();
            }
        }

        if (_schedule.MaintenanceDue)
        {
            _ = await processor.CleanupExpiredAsync(ct);
            _ = await processor.CheckLagAndAlertAsync(ct);
            _schedule.MaintenanceCompleted();
        }
    }

    private async Task RefreshAsync(NpgsqlDataSource database, int requested, CancellationToken ct)
    {
        if ((requested & (Setting | Connect)) != 0 || _schedule.SettingDue)
        {
            try
            {
                await _schedule.RefreshSettingAsync(database, ReplicaIdentity.Name(services), ct);
                Volatile.Write(ref _lastSettingAcknowledgement, clock.GetTimestamp());
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && Recoverable(ex))
            {
                Volatile.Write(ref _lastSettingAcknowledgement, long.MinValue);
                LogSettingFailure(logger, ex.GetType().Name, null);
            }
        }

        if ((requested & (Deadline | Connect)) != 0 || _schedule.WatchdogDue)
        {
            try
            {
                await _schedule.RefreshDeadlineAsync(database, ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && Recoverable(ex))
            {
                LogCycleFailed(logger, ex.GetType().Name, null);
            }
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
                    if (args.Channel == "identity_delivery_setting_changed")
                    {
                        Request(Setting);
                        return;
                    }

                    if (args.Channel == "identity_delivery_deadline_changed")
                    {
                        Request(Deadline);
                        return;
                    }

                    if (string.Equals(args.Channel, EventOutboxSql.EventKeyChangedChannel, StringComparison.Ordinal))
                    {
                        dispatcher.InvalidateSigningKeys();
                        return;
                    }

                    if (args.Channel == "identity_client_registry_changed" || args.Payload == "control_changed")
                    {
                        dispatcher.InvalidateEndpoints();
                        services.GetService<RegistryPulse>()?.Signal();
                        var wake = args.Channel == EventOutboxSql.OutboxReadyChannel ? Scan : 0;
                        Request(Recheck | Deadline | wake);
                        return;
                    }

                    SignalWake();
                };

                const string listenSql =
                    "LISTEN identity_event_outbox_ready; "
                    + "LISTEN identity_event_key_registry_changed; "
                    + "LISTEN identity_delivery_setting_changed; "
                    + "LISTEN identity_delivery_deadline_changed; "
                    + "LISTEN identity_client_registry_changed;";
                await using (var cmd = new NpgsqlCommand(listenSql, conn))
                {
                    await cmd.ExecuteNonQueryAsync(stoppingToken);
                }

                // Catch up on any key, control, or outbox changes missed while disconnected.
                dispatcher.InvalidateSigningKeys();
                dispatcher.InvalidateEndpoints();
                services.GetService<RegistryPulse>()?.Signal();
                Request(Connect | Scan | Recheck);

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
