using System.Diagnostics;
using System.Net;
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
public sealed class Stage6Round7RemediationTests(SharedPostgresFixture fixture) : IDisposable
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

    // Medium #1: Hanging logout retries MUST NOT delay a fresh sign-out event or its first-time backchannel logout,
    // whether or not an ordinary event is in the same batch.
    [Theory]
    [InlineData(1, true)]
    [InlineData(24, true)]
    [InlineData(24, false)]
    public async Task HangingLogoutRetries_DoNotDelayFreshSignOutEventOrFirstTimeLogout(int retries, bool withOrdinary)
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        await SeedHangingRetriesAsync(cs, retries, withOrdinary);
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(ActorId, "fresh-r7", "retail-web-local", "retail", 1));
        await SignOutAsync(host, "fresh-r7");

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FailLogoutClientIds.Add("retail-android-local");
        harness.Retail.FailedLogoutDelay = TimeSpan.FromSeconds(3);

        var (sp, svc) = BuildRunningWorker(harness);
        await using var spLease = sp;
        using var svcLease = svc;

        var sw = Stopwatch.StartNew();
        await svc.StartAsync(CancellationToken.None);
        var eventAcceptedMs = await WaitForFreshSignOutAsync(harness.Retail, "fresh-r7", sw, TimeSpan.FromSeconds(10));
        sw.Stop();

        Assert.True(eventAcceptedMs >= 0 && eventAcceptedMs < 1500, $"Fresh sign-out event waited {eventAcceptedMs}ms");
        Assert.Contains(harness.Retail.Logouts, l => l.Sid == "fresh-r7");
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1.5), $"Fresh web logout waited {sw.Elapsed.TotalMilliseconds:F0}ms");

        using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await svc.StopAsync(stopCts.Token);
    }

    // Medium #1 corollary: When the first post fails 400 and all pending rows are ordinary, pending logout retries
    // still flush right before splitting the rejected ordinary rows.
    [Fact]
    public async Task OrdinaryOnly400Split_FlushesPendingLogoutRetriesBeforeSplitting()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        await ExecuteSqlAsync(
            cs,
            """
            INSERT INTO public.identity_event_outbox (
              id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
              payload_json, priority, status, attempts, next_attempt_at_utc, logout_scope,
              logout_sid, logout_client_ids, event_delivered_at_utc
            )
            VALUES (
              gen_random_uuid(), 'retail', 1, @actor, 'SessionRevoked', now(), 1,
              '{"sid":"retry-web"}', 1, 'pending', 1, now() - interval '5 s', 'session',
              'retry-web', ARRAY['retail-web-local'], now() - interval '5 s'
            );
            """,
            ("actor", ActorId));

        var due = DateTimeOffset.UtcNow.AddSeconds(-1);
        for (var i = 2; i <= 21; i++)
        {
            await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
                cs, new(ActorId, "retail", i, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, due));
        }

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FaultMode = StubFaultMode.Delay;
        harness.Retail.InjectedDelay = TimeSpan.FromMilliseconds(35);
        harness.Retail.RejectEventTypes.Add(LifecycleEventTypes.ProfileChanged);

        var processor = CreateProcessor(harness, TimeProvider.System);
        var sw = Stopwatch.StartNew();
        Assert.Equal(21, await processor.StartBackgroundBatchAsync(CancellationToken.None));
        while (!harness.Retail.Logouts.Any(l => l.Sid == "retry-web") && sw.Elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(20);
        }

        sw.Stop();
        Assert.Contains(harness.Retail.Logouts, l => l.Sid == "retry-web");
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1.2), $"Logout retry waited {sw.Elapsed.TotalMilliseconds:F0}ms");
        await processor.DrainInFlightAsync(CancellationToken.None);
    }

    // Low #2: A slow batch split spanning > 5 minutes MUST stamp each bisected envelope (and subsequent logout token)
    // with the current clock time so healthy events are never rejected as expired and wrongly quarantined.
    [Fact]
    public async Task SlowBatchSplitOverFiveMinutes_SignsWithCurrentTimeAndDeliversAllHealthyEvents()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        for (var i = 1; i <= 100; i++)
        {
            await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
                cs, new(ActorId, "retail", i, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, clock.GetUtcNow()));
        }

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);

        await MarkRejectedIdsAsync(cs, harness.Retail);

        // Advance simulated clock by 3s on every HTTP event POST (> 8 min total across 170+ split calls),
        // and fail expired tokens with HTTP 400.
        harness.Retail.OnEventPost = () => clock.Advance(TimeSpan.FromSeconds(3));
        harness.Retail.InvalidTokenStatus = HttpStatusCode.BadRequest;

        var processor = CreateProcessor(harness, clock);
        Assert.Equal(100, await processor.ProcessBatchAsync(CancellationToken.None));

        const string healthySql = """
            SELECT count(*)::int FROM public.identity_event_outbox
            WHERE (stream_position % 10 = 0 OR stream_position <= 2) AND status = 'delivered'
            """;
        const string badSql = """
            SELECT count(*)::int FROM public.identity_event_outbox
            WHERE stream_position % 10 <> 0 AND stream_position > 2 AND status = 'quarantined'
            """;
        Assert.Equal(12, await CountSqlAsync(cs, healthySql));
        Assert.Equal(88, await CountSqlAsync(cs, badSql));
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

    private static async Task SeedHangingRetriesAsync(string cs, int retries, bool withOrdinary)
    {
        await ExecuteSqlAsync(
            cs,
            """
            INSERT INTO public.identity_event_outbox (
              id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
              payload_json, priority, status, attempts, next_attempt_at_utc, logout_scope,
              logout_sid, logout_client_ids, event_delivered_at_utc
            )
            SELECT gen_random_uuid(), 'retail', g, @actor, 'SessionRevoked', now(), 1,
                   '{"sid":"old"}', 1, 'pending', 1, now() - interval '5 s', 'session',
                   'old-' || g, ARRAY['retail-android-local'], now() - interval '5 s'
            FROM generate_series(1, @retries) g;
            INSERT INTO public.identity_product_stream_counters VALUES ('retail', 900, now())
              ON CONFLICT (product) DO UPDATE SET last_position = 900;
            UPDATE public.identity_client_registrations
            SET backchannel_logout_uri = (
              SELECT backchannel_logout_uri FROM public.identity_client_registrations WHERE client_id = 'retail-web-local'
            )
            WHERE client_id = 'retail-android-local';
            """,
            ("actor", ActorId),
            ("retries", retries));

        if (withOrdinary)
        {
            var due = DateTimeOffset.UtcNow.AddSeconds(-1);
            await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
                cs, new(ActorId, "retail", 800, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, due));
        }
    }

    private static async Task SignOutAsync(IdentityHostFactory host, string sid)
    {
        using var scope = host.Services.CreateScope();
        var res = await scope.ServiceProvider.GetRequiredService<ISessionService>()
            .SignOutSessionAsync(ActorId, sid, "sign_out_here", default);
        Assert.False(res.IsError);
    }

    private static LifecycleEventDeliveryProcessor CreateProcessor(WorkerTestHarness harness, TimeProvider clock) =>
        new(
            harness.Database,
            harness.Dispatcher,
            Options.Create(new SessionsEventsOptions { DeliveryBatchLimit = 100 }),
            clock,
            NullLogger<LifecycleEventDeliveryProcessor>.Instance);

    private static (ServiceProvider Services, EventDeliveryWorkerService Worker) BuildRunningWorker(WorkerTestHarness harness)
    {
        var opts = Options.Create(new SessionsEventsOptions());
        var sp = new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(CreateProcessor(harness, TimeProvider.System))
            .BuildServiceProvider();
        var svc = new EventDeliveryWorkerService(
            sp, opts, TimeProvider.System, NullLogger<EventDeliveryWorkerService>.Instance);
        return (sp, svc);
    }

    private static async Task<long> WaitForFreshSignOutAsync(
        StubProductEndpointState retail, string sid, Stopwatch sw, TimeSpan timeout)
    {
        long eventAcceptedMs = -1;
        while ((eventAcceptedMs < 0 || !retail.Logouts.Any(l => l.Sid == sid)) && sw.Elapsed < timeout)
        {
            if (eventAcceptedMs < 0 && retail.Envelopes.Any(e => e.Events.Any(ev => ev.Type == LifecycleEventTypes.SessionRevoked)))
            {
                eventAcceptedMs = sw.ElapsedMilliseconds;
            }

            await Task.Delay(20);
        }

        return eventAcceptedMs;
    }

    private static async Task MarkRejectedIdsAsync(string cs, StubProductEndpointState retail)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT id::text FROM public.identity_event_outbox WHERE stream_position % 10 <> 0 AND stream_position > 2", conn);
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            retail.RejectEventIds.Add(reader.GetString(0));
        }
    }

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
