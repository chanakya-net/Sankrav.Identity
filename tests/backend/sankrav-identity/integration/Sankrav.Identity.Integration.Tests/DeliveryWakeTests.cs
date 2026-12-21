using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Worker.Services;
using static Sankrav.Identity.Integration.Tests.Stage6SessionsEventsLogoutIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class DeliveryWakeTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory().FullName;
    private static readonly Guid Actor = Guid.Parse("20000000-0000-0000-0000-000000000001");

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Fact]
    public async Task WatchdogAndMaintenance_DoNotClaimANewMissedEventUntilShortenedDeadline()
    {
        var (db, host, path) = await CreateSutAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var harness = await CreateWorkerPipelineAsync(db, http, path);
        await using var services = BuildServices(harness);
        var clock = new JumpClock();
        using var worker = new EventDeliveryWorkerService(
            services,
            Options.Create(new SessionsEventsOptions { PausedLogoutRecheckSeconds = 1 }),
            clock,
            NullLogger<EventDeliveryWorkerService>.Instance);
        using var monitor = new CommandMonitor();
        await worker.StartAsync(default);
        try
        {
            await WaitForWorkerAsync(worker, 1);
            await Task.Delay(300);
            Assert.Contains(monitor.TakeWithSql(), IsClaim);
            await InsertMissedEventAsync(db, 1);
            clock.Advance(TimeSpan.FromMinutes(8));
            await ExecuteAsync(db, """
                INSERT INTO identity_delivery_setting(version,idle_fallback_minutes) VALUES (2,15);
                SELECT pg_notify('identity_delivery_setting_changed','');
                """);
            await WaitForWorkerAsync(worker, 2);
            clock.Advance(TimeSpan.FromMinutes(4));
            await ExecuteAsync(db, "SELECT pg_notify('identity_client_registry_changed','')");
            await Task.Delay(1200);
            var statements = monitor.TakeWithSql();
            Assert.DoesNotContain(statements, IsClaim);
            Assert.Contains(statements, s => s.Contains("identity_delivery_deadline", StringComparison.Ordinal));
            Assert.Contains(statements, s => s.Contains("logout_paused", StringComparison.Ordinal));
            Assert.Equal(0, worker.ProcessedCount);
            await ExecuteAsync(db, """
                INSERT INTO identity_delivery_setting(version,idle_fallback_minutes) VALUES (3,10);
                SELECT pg_notify('identity_delivery_setting_changed','');
                """);
            await WaitForWorkerAsync(worker, 3);
            await WaitForDeliveryAsync(harness, 1);
            Assert.Contains(monitor.TakeWithSql(), IsClaim);
        }
        finally
        {
            await worker.StopAsync(default);
        }
    }

    [Fact]
    public async Task SurvivorHonorsDurableRetryAndAbandonedLeaseWithoutWaitingForFallback()
    {
        var (db, host, path) = await CreateSutAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var harness = await CreateWorkerPipelineAsync(db, http, path);
        await using var services = BuildServices(harness);
        using var worker = new EventDeliveryWorkerService(
            services,
            Options.Create(new SessionsEventsOptions()),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);
        await ExecuteAsync(db, "INSERT INTO identity_delivery_setting(version,idle_fallback_minutes) VALUES(2,22)");
        await worker.StartAsync(default);
        try
        {
            await WaitForWorkerAsync(worker, 2);
            await Task.Delay(300);
            await InsertMissedEventAsync(db, 1);
            await InsertMissedEventAsync(db, 2);
            await ExecuteAsync(db, """
                BEGIN;
                UPDATE identity_event_outbox SET attempts=1, next_attempt_at_utc=now() + interval '1 second' WHERE stream_position=1;
                UPDATE identity_event_outbox SET attempts=1, status='in_progress', lease_id=gen_random_uuid(),
                    lease_expires_at_utc=now() + interval '2 seconds' WHERE stream_position=2;
                SELECT pg_notify('identity_delivery_deadline_changed','');
                COMMIT;
                """);
            await Task.Delay(300);
            Assert.Equal(0, worker.ProcessedCount);
            await WaitForDeliveryAsync(harness, 2);
            Assert.Equal(2, worker.ProcessedCount);
        }
        finally
        {
            await worker.StopAsync(default);
        }
    }

    private static bool IsClaim(string sql) => sql.Contains("FOR UPDATE OF o SKIP LOCKED", StringComparison.Ordinal);

    private static async Task WaitForWorkerAsync(EventDeliveryWorkerService worker, int version)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (worker.SettingVersion != version)
        {
            await Task.Delay(50, timeout.Token);
        }
    }

    private static async Task WaitForDeliveryAsync(WorkerTestHarness harness, int count)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        while (harness.Retail.SeenEventIds.Count < count)
        {
            await Task.Delay(50, timeout.Token);
        }
    }

    private static Task InsertMissedEventAsync(ProvisionedDatabase db, int position) =>
        InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(Actor, "retail", position, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, DateTimeOffset.UtcNow));

    private static async Task ExecuteAsync(ProvisionedDatabase db, string sql)
    {
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    private static ServiceProvider BuildServices(WorkerTestHarness harness) =>
        new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(harness.Processor)
            .BuildServiceProvider();

    private async Task<(ProvisionedDatabase Database, IdentityHostFactory Host, string WorkerPath)> CreateSutAsync()
    {
        var hostPath = Path.Combine(_folder, "host.json");
        var workerPath = Path.Combine(_folder, "worker.json");
        var db = await fixture.CreateMigratedDatabaseAsync(true, hostPath, workerPath);
        var host = new IdentityHostFactory(db.HostRuntimeConnectionString, hostPath, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host, workerPath);
    }

    private sealed class JumpClock : TimeProvider
    {
        private long _offset;
        public override long GetTimestamp() => Stopwatch.GetTimestamp() + Interlocked.Read(ref _offset);
        public void Advance(TimeSpan duration) => Interlocked.Add(ref _offset, (long)(duration.TotalSeconds * TimestampFrequency));
    }
}
