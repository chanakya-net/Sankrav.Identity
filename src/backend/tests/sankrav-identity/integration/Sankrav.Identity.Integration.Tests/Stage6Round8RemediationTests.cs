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
public sealed class Stage6Round8RemediationTests(SharedPostgresFixture fixture) : IDisposable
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

    // Medium #1: Hanging logout retries MUST count as standard work and MUST NOT claim the reserved
    // urgent slot, so fresh sign-outs still deliver immediately even with 400+ stuck retries queued.
    [Fact]
    public async Task HangingLogoutRetries_CannotOccupyReservedSlot_AndDoNotBlockFreshSignOut()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        await SeedStuckLogoutRetriesAsync(cs, 400);

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FailLogoutClientIds.Add("retail-android-local");
        harness.Retail.FailedLogoutDelay = TimeSpan.FromSeconds(4);

        var (sp, svc) = BuildRunningWorker(harness);
        await using var spLease = sp;
        using var svcLease = svc;

        await svc.StartAsync(CancellationToken.None);

        var claimedRetries = await WaitForInProgressRetriesAsync(cs, 100, TimeSpan.FromSeconds(5));
        Assert.Equal(100, claimedRetries);

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(ActorId, "fresh-r8", "retail-web-local", "retail", 1));
        var sw = Stopwatch.StartNew();
        await SignOutAsync(host, "fresh-r8");
        var eventAcceptedMs = await WaitForFreshSignOutAsync(harness.Retail, "fresh-r8", sw, TimeSpan.FromSeconds(5));
        sw.Stop();

        Assert.True(eventAcceptedMs >= 0 && eventAcceptedMs < 1500, $"Fresh sign-out event waited {eventAcceptedMs}ms");
        Assert.Contains(harness.Retail.Logouts, l => l.Sid == "fresh-r8" && l.ClientId == "retail-web-local");
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1.5), $"Fresh sign-out logout waited {sw.Elapsed.TotalMilliseconds:F0}ms");

        using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await svc.StopAsync(stopCts.Token);
    }

    // Medium #2: Disabling an app stops new sign-ins only; disabled apps MUST still receive back-channel
    // logout calls, while enabled apps' event_endpoint_uri takes precedence over disabled apps.
    [Fact]
    public async Task DisabledApp_StillReceivesBackchannelLogout_AndPrefersEnabledEventEndpoint()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(ActorId, "dual-r8", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(ActorId, "dual-r8", "retail-android-local", "retail", 1));

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        var enabledEventUri = (await harness.Endpoints.GetAsync("retail", CancellationToken.None))!.EventEndpointUri!;

        await ExecuteSqlAsync(
            cs,
            """
            UPDATE public.identity_client_registrations
            SET disabled = true,
                event_endpoint_uri = 'https://disabled-android.invalid/events',
                backchannel_logout_uri = (
                  SELECT backchannel_logout_uri FROM public.identity_client_registrations WHERE client_id = 'retail-web-local'
                )
            WHERE client_id = 'retail-android-local';
            """);
        harness.Endpoints.Invalidate();

        var resolved = await harness.Endpoints.GetAsync("retail", CancellationToken.None);
        Assert.NotNull(resolved);
        Assert.Equal(enabledEventUri, resolved.EventEndpointUri);
        Assert.Contains(resolved.LogoutTargets, t => t.ClientId == "retail-web-local");
        Assert.Contains(resolved.LogoutTargets, t => t.ClientId == "retail-android-local");

        await SignOutAsync(host, "dual-r8");

        var processor = CreateProcessor(harness);
        Assert.Equal(1, await processor.ProcessBatchAsync(CancellationToken.None));

        Assert.Contains(harness.Retail.Logouts, l => l.Sid == "dual-r8" && l.ClientId == "retail-web-local");
        Assert.Contains(harness.Retail.Logouts, l => l.Sid == "dual-r8" && l.ClientId == "retail-android-local");
        Assert.Equal(
            1,
            await CountSqlAsync(
                cs, "SELECT count(*)::int FROM public.identity_event_outbox WHERE logout_sid = 'dual-r8' AND status = 'delivered'"));
    }

    // Medium #2 corollary: Even if every app for a product is disabled, product lifecycle events continue
    // delivering and paused logouts for disabled apps reconcile back to pending once resumed.
    [Fact]
    public async Task AllProductAppsDisabled_StillDeliversEvents_AndReconcilesPausedLogouts()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var cs = db.DeployerConnectionString;

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);

        await ExecuteSqlAsync(
            cs,
            """
            UPDATE public.identity_client_registrations
            SET backchannel_logout_uri = (
              SELECT backchannel_logout_uri FROM public.identity_client_registrations WHERE client_id = 'retail-web-local'
            )
            WHERE client_id = 'retail-android-local';
            UPDATE public.identity_client_registrations SET disabled = true WHERE product = 'retail';
            INSERT INTO public.identity_event_outbox (
              id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
              payload_json, priority, status, attempts, next_attempt_at_utc, logout_scope,
              logout_sid, logout_client_ids, event_delivered_at_utc
            )
            VALUES (
              gen_random_uuid(), 'retail', 1, @actor, 'SessionRevoked', now(), 1,
              '{"sid":"paused-disabled"}', 1, 'logout_paused', 0, now(), 'session',
              'paused-disabled', ARRAY['retail-android-local'], now() - interval '1 m'
            );
            """,
            ("actor", ActorId));

        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            cs,
            new(ActorId, "retail", 2, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":3}", 10, DateTimeOffset.UtcNow));

        harness.Endpoints.Invalidate();
        var processor = CreateProcessor(harness);

        Assert.Equal(1, await processor.ReconcilePausedLogoutsAsync(CancellationToken.None));
        Assert.Equal(2, await processor.ProcessBatchAsync(CancellationToken.None));

        Assert.Contains(harness.Retail.Envelopes, e => e.Events.Any(ev => ev.Type == LifecycleEventTypes.ProfileChanged));
        Assert.Contains(harness.Retail.Logouts, l => l.Sid == "paused-disabled" && l.ClientId == "retail-android-local");
        Assert.Equal(2, await CountSqlAsync(cs, "SELECT count(*)::int FROM public.identity_event_outbox WHERE status = 'delivered'"));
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
            INSERT INTO public.identity_product_stream_counters VALUES ('retail', 900, now())
              ON CONFLICT (product) DO UPDATE SET last_position = 900;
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

    private static LifecycleEventDeliveryProcessor CreateProcessor(WorkerTestHarness harness) =>
        new(
            harness.Database,
            harness.Dispatcher,
            Options.Create(new SessionsEventsOptions { DeliveryBatchLimit = 100 }),
            TimeProvider.System,
            NullLogger<LifecycleEventDeliveryProcessor>.Instance);

    private static (ServiceProvider Services, EventDeliveryWorkerService Worker) BuildRunningWorker(WorkerTestHarness harness)
    {
        var opts = Options.Create(new SessionsEventsOptions());
        var sp = new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(CreateProcessor(harness))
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
            count = await CountSqlAsync(
                cs, "SELECT count(*)::int FROM public.identity_event_outbox WHERE status = 'in_progress'");
            if (count >= expected)
            {
                await Task.Delay(150);
                return await CountSqlAsync(
                    cs, "SELECT count(*)::int FROM public.identity_event_outbox WHERE status = 'in_progress'");
            }

            await Task.Delay(25);
        }

        return count;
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
