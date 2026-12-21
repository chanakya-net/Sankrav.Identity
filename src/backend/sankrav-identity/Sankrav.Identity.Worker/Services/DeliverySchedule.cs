using Npgsql;
using Sankrav.Identity.Application.Events;

namespace Sankrav.Identity.Worker.Services;

// Single writer (the delivery loop). All deadlines use elapsed time so wall-clock
// changes and unrelated notifications cannot move the last completed scan.
public sealed class DeliverySchedule(TimeProvider clock, SessionsEventsOptions options)
{
    private readonly long _origin = clock.GetTimestamp();
    private readonly TimeSpan _maintenance = TimeSpan.FromSeconds(Math.Max(5, options.CleanupIntervalSeconds));
    private readonly TimeSpan _recheck = TimeSpan.FromSeconds(Math.Max(1, options.PausedLogoutRecheckSeconds));
    private TimeSpan _lastScan;
    private TimeSpan _nextMaintenance = TimeSpan.FromSeconds(Math.Max(5, options.CleanupIntervalSeconds));
    private TimeSpan _nextRecheck = TimeSpan.FromSeconds(Math.Max(1, options.PausedLogoutRecheckSeconds));
    private TimeSpan _nextSetting;
    private TimeSpan _nextWatchdog;
    private TimeSpan _scheduled = TimeSpan.MaxValue;
    private TimeSpan _scheduledFloor;
    private TimeSpan _interval = TimeSpan.FromMinutes(10);

    private TimeSpan Elapsed => clock.GetElapsedTime(_origin);
    public long Version { get; private set; }
    public TimeSpan IdleRemaining => _interval - (Elapsed - _lastScan);
    public bool ScheduledDue => Elapsed >= _scheduled && Elapsed >= _scheduledFloor;
    public bool MaintenanceDue => Elapsed >= _nextMaintenance;
    public bool RecheckDue => Elapsed >= _nextRecheck;
    public bool SettingDue => Elapsed >= _nextSetting;
    public bool WatchdogDue => Elapsed >= _nextWatchdog;

    public TimeSpan WaitDuration()
    {
        var now = Elapsed;
        var next = Min(_nextSetting, _nextWatchdog);
        next = Min(next, Min(_nextMaintenance, _nextRecheck));
        next = Min(next, Max(_scheduled, _scheduledFloor));
        return Max(TimeSpan.Zero, Min(next - now, IdleRemaining));
    }

    private static TimeSpan Max(TimeSpan a, TimeSpan b) => a > b ? a : b;
    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;

    public void ScanCompleted()
    {
        _lastScan = Elapsed;
        if (ScheduledDue)
        {
            // The row may be locked by another claimant, or waiting for a
            // local concurrency slot. Do not spin if the deadline stays due.
            _scheduledFloor = _lastScan + TimeSpan.FromMilliseconds(500);
            _nextWatchdog = _lastScan;
            _scheduled = TimeSpan.MaxValue;
        }
    }

    public void MaintenanceCompleted() => _nextMaintenance = Elapsed + _maintenance;
    public void RecheckCompleted() => _nextRecheck = Elapsed + _recheck;

    public void Apply(long version, int minutes)
    {
        if (version <= Version || minutes < 1)
        {
            return;
        }

        _interval = TimeSpan.FromMinutes(minutes);
        Version = version;
    }

    public async Task RefreshSettingAsync(NpgsqlDataSource database, string instance, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(database);
        _nextSetting = Elapsed + TimeSpan.FromSeconds(10);
        const string read = """
            SELECT version, idle_fallback_minutes FROM public.identity_delivery_setting ORDER BY version DESC LIMIT 1
            """;
        await using (var command = database.CreateCommand(read))
        {
            command.CommandTimeout = 2;
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct) || reader.GetInt64(0) < Version || reader.GetInt32(1) < 1)
            {
                throw new InvalidOperationException("Delivery setting unavailable.");
            }

            Apply(reader.GetInt64(0), reader.GetInt32(1));
        }

        const string write = """
            INSERT INTO public.identity_delivery_observation(instance, version, observed_at)
            VALUES ($1, $2, statement_timestamp())
            ON CONFLICT (instance) DO UPDATE SET version = excluded.version, observed_at = excluded.observed_at
            WHERE identity_delivery_observation.version <= excluded.version
            """;
        await using var ack = database.CreateCommand(write);
        ack.CommandTimeout = 2;
        ack.Parameters.AddWithValue(instance);
        ack.Parameters.AddWithValue(Version);
        if (await ack.ExecuteNonQueryAsync(ct) != 1)
        {
            throw new InvalidOperationException("A newer delivery setting observation already exists.");
        }
    }

    public async Task RefreshDeadlineAsync(NpgsqlDataSource database, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(database);
        _nextWatchdog = Elapsed + TimeSpan.FromSeconds(5);
        const string sql = "SELECT due - statement_timestamp() FROM public.identity_delivery_deadline";
        await using var command = database.CreateCommand(sql);
        command.CommandTimeout = 2;
        var remaining = await command.ExecuteScalarAsync(ct);
        _scheduled = remaining is TimeSpan delay ? Elapsed + Max(TimeSpan.Zero, delay) : TimeSpan.MaxValue;
    }
}
