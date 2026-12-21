using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round9RemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private static readonly Guid ActorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // Issue 1: CleanupSql deletes old logout_paused rows past retention (while keeping recent paused rows
    // and old paused rows with live tombstones), includes them in DeletedOutboxRows, and leaves delivered
    // row cleanup unchanged.
    [Fact]
    public async Task PausedLogoutCleanup_DeletesOldPausedRowsRespectsRetentionAndLiveTombstones()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var now = clock.GetUtcNow();
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        await SeedPausedAndDeliveredCleanupFixturesAsync(cs, now);

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);
        var outcome = await harness.Processor.CleanupExpiredAsync(CancellationToken.None);

        // Deleted: 1 expired tombstone, and 3 outbox rows (old paused w/ expired tombstone, old subject paused, old delivered).
        Assert.Equal(1, outcome.DeletedTombstones);
        Assert.Equal(3, outcome.DeletedOutboxRows);

        Assert.Equal(0, await CountOutboxAtPositionAsync(cs, 1)); // old paused (expired tombstone) -> deleted
        Assert.Equal(0, await CountOutboxAtPositionAsync(cs, 2)); // old paused (subject logout, null sid) -> deleted
        Assert.Equal(1, await CountOutboxAtPositionAsync(cs, 3)); // recent paused -> kept
        Assert.Equal(1, await CountOutboxAtPositionAsync(cs, 4)); // old paused with live tombstone -> kept
        Assert.Equal(0, await CountOutboxAtPositionAsync(cs, 5)); // old delivered -> deleted
        Assert.Equal(1, await CountOutboxAtPositionAsync(cs, 6)); // recent delivered -> kept
    }

    // Issue 2: With hundreds of stuck logout retries on a hanging endpoint, retries hold at most 1 slot,
    // ordinary events and fresh sign-outs both deliver promptly, and retries drain once the endpoint recovers.
    [Fact]
    public async Task StuckLogoutRetries_CapAtOneSlot_KeepOrdinaryAndRevocationPrompt_AndDrainOnRecovery()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        await SeedStuckLogoutRetriesAsync(cs, 300);

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FailLogoutClientIds.Add("retail-android-local");
        harness.Retail.FailedLogoutDelay = TimeSpan.FromSeconds(4);

        var (sp, svc) = BuildRunningWorker(harness);
        await using var spLease = sp;
        using var svcLease = svc;

        await svc.StartAsync(CancellationToken.None);

        var inProgressRetries = await WaitForInProgressRetriesAsync(cs, 100, TimeSpan.FromSeconds(5));
        Assert.Equal(100, inProgressRetries);

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(ActorId, "fresh-r9", "retail-web-local", "retail", 1));
        var sw = Stopwatch.StartNew();
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            cs, new(ActorId, "retail", 901, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":9}", 10, DateTimeOffset.UtcNow));
        await SignOutAsync(host, "fresh-r9");
        svc.SignalWake();

        var (ordinaryMs, revocationMs) = await WaitForOrdinaryAndRevocationAsync(
            harness.Retail, "fresh-r9", sw, TimeSpan.FromSeconds(5));
        sw.Stop();

        Assert.True(ordinaryMs >= 0 && ordinaryMs < 1500, $"Ordinary event waited {ordinaryMs}ms behind stuck retries");
        Assert.True(revocationMs >= 0 && revocationMs < 1500, $"Fresh sign-out event waited {revocationMs}ms behind stuck retries");
        Assert.Contains(harness.Retail.Logouts, l => l.Sid == "fresh-r9" && l.ClientId == "retail-web-local");
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1.5), $"Combined delivery waited {sw.Elapsed.TotalMilliseconds:F0}ms");
        Assert.True(await CountInProgressRetriesAsync(cs) <= 100, "Retries must never occupy more than one slot");

        // Recover the hanging logout endpoint and verify all 300 stuck retries drain cleanly.
        harness.Retail.FailLogoutClientIds.Clear();
        harness.Retail.FailedLogoutDelay = TimeSpan.Zero;
        await ExecuteSqlAsync(
            cs,
            "UPDATE public.identity_event_outbox SET next_attempt_at_utc = now() - interval '1 s' WHERE status = 'pending'");
        svc.SignalWake();

        var deliveredRetries = await WaitForDeliveredRetriesAsync(cs, 300, TimeSpan.FromSeconds(12));
        Assert.Equal(300, deliveredRetries);

        using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await svc.StopAsync(stopCts.Token);
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host, string WorkerSecrets)> CreateStackAsync()
    {
        var hostSecrets = Path.Combine(_tempDir, $"h-{Guid.NewGuid():N}.json");
        var workerSecrets = Path.Combine(_tempDir, $"w-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(
            seedFixtures: true, hostSecretsPath: hostSecrets, workerSecretsPath: workerSecrets);
        await SecondaryLogoutRegistration.AddAsync(db);
        var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host, workerSecrets);
    }

    private static async Task SeedPausedAndDeliveredCleanupFixturesAsync(string cs, DateTimeOffset now) =>
        await ExecuteSqlAsync(
            cs,
            """
            INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
            VALUES
              ('sid-paused-expired', @actor, @old, @now - interval '1 day'),
              ('sid-paused-live', @actor, @old, @now + interval '5 days');

            INSERT INTO public.identity_event_outbox (
              id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
              payload_json, priority, status, attempts, next_attempt_at_utc, logout_scope,
              logout_sid, event_delivered_at_utc, delivered_at_utc
            )
            VALUES
              (gen_random_uuid(), 'retail', 1, @actor, 'SessionRevoked', @old, 1, '{"sid":"sid-paused-expired"}',
               1, 'logout_paused', 0, @old, 'session', 'sid-paused-expired', @old, NULL),
              (gen_random_uuid(), 'retail', 2, @actor, 'SecurityRevisionChanged', @old, 1, '{"revision":2}',
               1, 'logout_paused', 0, @old, 'subject', NULL, @old, NULL),
              (gen_random_uuid(), 'retail', 3, @actor, 'SecurityRevisionChanged', @recent, 1, '{"revision":3}',
               1, 'logout_paused', 0, @recent, 'subject', NULL, @recent, NULL),
              (gen_random_uuid(), 'retail', 4, @actor, 'SessionRevoked', @old, 1, '{"sid":"sid-paused-live"}',
               1, 'logout_paused', 0, @old, 'session', 'sid-paused-live', @old, NULL),
              (gen_random_uuid(), 'retail', 5, @actor, 'ProfileChanged', @old, 1, '{"profileVersion":1}',
               10, 'delivered', 1, @old, NULL, NULL, @old, @old),
              (gen_random_uuid(), 'retail', 6, @actor, 'ProfileChanged', @recent, 1, '{"profileVersion":2}',
               10, 'delivered', 1, @recent, NULL, NULL, @recent, @recent);
            """,
            ("actor", ActorId),
            ("now", now),
            ("old", now.AddDays(-40)),
            ("recent", now.AddDays(-5)));

    private static async Task SeedStuckLogoutRetriesAsync(string cs, int count) =>
        await ExecuteSqlAsync(
            cs,
            """
            INSERT INTO public.identity_event_outbox (
              id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
              payload_json, priority, status, attempts, next_attempt_at_utc, logout_scope,
              logout_sid, logout_client_ids, event_delivered_at_utc
            )
            SELECT gen_random_uuid(), 'retail', g, @actor, 'SessionRevoked', now(), 1,
                   '{"sid":"stuck"}', 1, 'pending', 1, now() - interval '5 s', 'session',
                   'stuck-' || g, ARRAY['retail-android-local'], now() - interval '5 s'
            FROM generate_series(1, @count) g;
            INSERT INTO public.identity_product_stream_counters VALUES ('retail', 950, now())
              ON CONFLICT (product) DO UPDATE SET last_position = 950;
            UPDATE public.identity_client_registrations
            SET backchannel_logout_uri = (
              SELECT backchannel_logout_uri FROM public.identity_client_registrations WHERE client_id = 'retail-web-local'
            )
            WHERE client_id = 'retail-android-local';
            """,
            ("actor", ActorId),
            ("count", count));

    private static async Task SignOutAsync(IdentityHostFactory host, string sid)
    {
        using var scope = host.Services.CreateScope();
        var res = await scope.ServiceProvider.GetRequiredService<ISessionService>()
            .SignOutSessionAsync(ActorId, sid, "sign_out_here", default);
        Assert.False(res.IsError);
    }

    private static (ServiceProvider Services, EventDeliveryWorkerService Worker) BuildRunningWorker(WorkerTestHarness harness)
    {
        var opts = Options.Create(new SessionsEventsOptions
        {
            DeliveryBatchLimit = 100,
            RetryInitialSeconds = 1,
            RetryMaximumSeconds = 1,
            FallbackPollSeconds = 1,
        });
        var processor = new LifecycleEventDeliveryProcessor(
            harness.Database,
            harness.Dispatcher,
            opts,
            TimeProvider.System,
            NullLogger<LifecycleEventDeliveryProcessor>.Instance);
        var sp = new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(processor)
            .BuildServiceProvider();
        var svc = new EventDeliveryWorkerService(
            sp, opts, TimeProvider.System, NullLogger<EventDeliveryWorkerService>.Instance);
        return (sp, svc);
    }

    private static async Task<int> WaitForInProgressRetriesAsync(string cs, int expected, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        var count = 0;
        while (sw.Elapsed < timeout)
        {
            count = await CountInProgressRetriesAsync(cs);
            if (count >= expected)
            {
                await Task.Delay(200);
                return await CountInProgressRetriesAsync(cs);
            }

            await Task.Delay(25);
        }

        return count;
    }

    private static async Task<(long OrdinaryMs, long RevocationMs)> WaitForOrdinaryAndRevocationAsync(
        StubProductEndpointState retail, string sid, Stopwatch sw, TimeSpan timeout)
    {
        long ordinaryMs = -1;
        long revocationMs = -1;
        while ((ordinaryMs < 0 || revocationMs < 0 || !retail.Logouts.Any(l => l.Sid == sid)) && sw.Elapsed < timeout)
        {
            if (ordinaryMs < 0 && retail.Envelopes.Any(e => e.Events.Any(ev => ev.Type == LifecycleEventTypes.ProfileChanged)))
            {
                ordinaryMs = sw.ElapsedMilliseconds;
            }

            if (revocationMs < 0 && retail.Envelopes.Any(e => e.Events.Any(ev => ev.Type == LifecycleEventTypes.SessionRevoked)))
            {
                revocationMs = sw.ElapsedMilliseconds;
            }

            await Task.Delay(20);
        }

        return (ordinaryMs, revocationMs);
    }

    private static async Task<int> WaitForDeliveredRetriesAsync(string cs, int expected, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        var count = 0;
        while (sw.Elapsed < timeout)
        {
            count = await CountSqlAsync(
                cs,
                "SELECT count(*)::int FROM public.identity_event_outbox WHERE stream_position <= 300 AND status = 'delivered'");
            if (count >= expected)
            {
                return count;
            }

            await Task.Delay(50);
        }

        return count;
    }

    private static Task<int> CountOutboxAtPositionAsync(string cs, long pos) =>
        CountSqlAsync(cs, $"SELECT count(*)::int FROM public.identity_event_outbox WHERE stream_position = {pos}");

    private static Task<int> CountInProgressRetriesAsync(string cs) =>
        CountSqlAsync(
            cs,
            "SELECT count(*)::int FROM public.identity_event_outbox WHERE status = 'in_progress' AND event_delivered_at_utc IS NOT NULL");

    private static async Task ExecuteSqlAsync(string cs, string sql, params (string Name, object Value)[] parameters)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, conn);
        foreach (var (name, value) in parameters)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<int> CountSqlAsync(string cs, string sql)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, conn);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }
}
