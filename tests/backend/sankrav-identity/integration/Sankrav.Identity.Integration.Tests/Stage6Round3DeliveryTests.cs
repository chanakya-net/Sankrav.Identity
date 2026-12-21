using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round3DeliveryTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // High #1: Two bad events at positions 1 and 11 never block the 18 healthy events (ordinary OR revocations).
    [Fact]
    public async Task TwoBadEventsAtPositions1And11_DeliversAll18HealthyOrdinaryAndRevocationEvents()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var now = DateTimeOffset.UtcNow;

        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", 20, now);
        for (var i = 1; i <= 20; i++)
        {
            await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
                db.DeployerConnectionString,
                new(actorId, "garage", i, LifecycleEventTypes.SessionRevoked, $"{{\"sid\":\"rev-{i}\"}}", 1, now));
        }

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        await MarkRejectedPositionsAsync(db.DeployerConnectionString, "retail", worker.Retail, 1, 11);
        await MarkRejectedPositionsAsync(db.DeployerConnectionString, "garage", worker.Garage, 1, 11);

        // Process garage (20 revocations) first by pausing retail, then retail (20 ordinary), so each hits a full 20-row batch.
        using (var scope = host.Services.CreateScope())
        {
            var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
            Assert.False((await admin.SetDeliveryControlAsync(
                DeliveryControlScopes.ProductEvents, "retail", false, "ops", "Isolate garage batch", default)).IsError);
        }

        Assert.Equal(20, await worker.Processor.ProcessBatchAsync(default));
        using (var scope = host.Services.CreateScope())
        {
            var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
            Assert.False((await admin.SetDeliveryControlAsync(
                DeliveryControlScopes.ProductEvents, "retail", true, "ops", "Resume retail batch", default)).IsError);
        }

        Assert.Equal(20, await worker.Processor.ProcessBatchAsync(default));

        Assert.Equal(18, worker.Retail.SeenEventIds.Count);
        Assert.Equal(18, worker.Garage.SeenEventIds.Count);
        Assert.Equal("quarantined", await ReadStatusAsync(db.DeployerConnectionString, "retail", 1));
        Assert.Equal("quarantined", await ReadStatusAsync(db.DeployerConnectionString, "retail", 11));
        Assert.Equal("quarantined", await ReadStatusAsync(db.DeployerConnectionString, "garage", 1));
        Assert.Equal("quarantined", await ReadStatusAsync(db.DeployerConnectionString, "garage", 11));
        Assert.Equal(18, await CountStatusAsync(db.DeployerConnectionString, "retail", "delivered"));
        Assert.Equal(18, await CountStatusAsync(db.DeployerConnectionString, "garage", "delivered"));
    }

    // High #2: Running worker with a warm endpoint cache clears cache on resume and delivers logout immediately;
    // periodic reconciliation also rescues any in-flight row parked right after resume.
    [Fact]
    public async Task RunningWorkerWithWarmCache_ResumesPausedLogoutImmediatelyWithoutRestart()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-live-resume", "retail-web-local", "retail", 1));
        await SetLogoutControlAsync(host, "retail-web-local", enabled: false, "Pause");

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        await using var sp = BuildWorkerServices(harness);
        using var svc = CreateRunningWorker(sp);

        await svc.StartAsync(CancellationToken.None);
        await Task.Delay(250);

        await SignOutSessionAsync(host, actorId, "sid-live-resume");
        await WaitForStatusAsync(db.DeployerConnectionString, "retail", 1, "logout_paused");
        Assert.Single(harness.Retail.Envelopes);
        Assert.Empty(harness.Retail.Logouts);

        // Resume on the SAME running worker within 30s cache TTL -> cache invalidated & logout delivered immediately.
        await SetLogoutControlAsync(host, "retail-web-local", enabled: true, "Resume");
        await WaitForStatusAsync(db.DeployerConnectionString, "retail", 1, "delivered");
        Assert.Single(harness.Retail.Envelopes);
        Assert.Single(harness.Retail.Logouts);

        // Simulate an in-flight delivery parked as logout_paused right after resume -> periodic recheck rescues it!
        await InsertParkedLogoutRowAsync(db.DeployerConnectionString, actorId, "retail", 2, "sid-inflight-parked");
        await WaitForStatusAsync(db.DeployerConnectionString, "retail", 2, "delivered");
        Assert.Single(harness.Retail.Envelopes);
        Assert.Equal(2, harness.Retail.Logouts.Count);
        await svc.StopAsync(CancellationToken.None);
    }

    // Medium #3: Paused retail-web-local NEVER hides failing retail-android-local; per-client delivery tracked accurately.
    [Fact]
    public async Task PausedClientDoesNotHideAnotherClientsFailedLogout_TracksPerClientDelivery()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await EnableAndroidBackchannelLogoutAsync(db.DeployerConnectionString);
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-2cli", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-2cli", "retail-android-local", "retail", 1));
        await SetLogoutControlAsync(host, "retail-web-local", enabled: false, "Pause web");
        await SignOutSessionAsync(host, actorId, "sid-2cli");

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);
        worker.Retail.FailLogoutClientIds.Add("retail-android-local");

        // Attempt 1: event succeeds, web paused, android fails -> stays 'pending' with active lag alert!
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);
        Assert.Empty(worker.Retail.Logouts);
        Assert.Equal("pending", await ReadStatusAsync(db.DeployerConnectionString, "retail", 1));
        Assert.Equal("logout_delivery_failed", await ReadErrorAsync(db.DeployerConnectionString, "retail", 1));

        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(1L, Assert.Single(await worker.Processor.CheckLagAndAlertAsync(default)).PendingCount);

        // Android recovers while web stays paused -> android succeeds, row parks as logout_paused, lag clears!
        worker.Retail.FailLogoutClientIds.Clear();
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);
        Assert.Equal("retail-android-local", Assert.Single(worker.Retail.Logouts).ClientId);
        Assert.Equal("logout_paused", await ReadStatusAsync(db.DeployerConnectionString, "retail", 1));
        Assert.Empty(await worker.Processor.CheckLagAndAlertAsync(default));

        // Web resumes -> ONLY web receives logout (no duplicate to android), row delivers cleanly!
        await SetLogoutControlAsync(host, "retail-web-local", enabled: true, "Resume web");
        worker.Dispatcher.InvalidateEndpoints();
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);
        var clients = worker.Retail.Logouts.Select(l => l.ClientId).OrderBy(c => c, StringComparer.Ordinal).ToArray();
        Assert.Equal(["retail-android-local", "retail-web-local"], clients);
        Assert.Equal("delivered", await ReadStatusAsync(db.DeployerConnectionString, "retail", 1));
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

    private static ServiceProvider BuildWorkerServices(WorkerTestHarness harness) =>
        new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(harness.Processor)
            .BuildServiceProvider();

    private static EventDeliveryWorkerService CreateRunningWorker(IServiceProvider sp) =>
        new(
            sp,
            Options.Create(new SessionsEventsOptions
            {
                FallbackPollSeconds = 1,
                CleanupIntervalSeconds = 60,
                PausedLogoutRecheckSeconds = 2,
            }),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);

    private static async Task SetLogoutControlAsync(IdentityHostFactory host, string clientId, bool enabled, string reason)
    {
        using var scope = host.Services.CreateScope();
        var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
        Assert.False((await admin.SetDeliveryControlAsync(
            DeliveryControlScopes.ClientLogout, clientId, enabled, "ops", reason, default)).IsError);
    }

    private static async Task SignOutSessionAsync(IdentityHostFactory host, Guid actorId, string sid)
    {
        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        Assert.False((await sessions.SignOutSessionAsync(actorId, sid, "sign_out_here", default)).IsError);
    }

    private static async Task MarkRejectedPositionsAsync(
        string cs, string product, StubProductEndpointState state, params long[] positions)
    {
        foreach (var pos in positions)
        {
            state.RejectEventIds.Add((await ReadIdAsync(cs, product, pos)).ToString("D"));
        }
    }

    private static async Task WaitForStatusAsync(string cs, string product, long pos, string expected)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (string.Equals(await ReadStatusAsync(cs, product, pos), expected, StringComparison.Ordinal))
            {
                return;
            }

            await Task.Delay(50);
        }

        Assert.Equal(expected, await ReadStatusAsync(cs, product, pos));
    }

    private static async Task InsertParkedLogoutRowAsync(string cs, Guid actorId, string product, long pos, string sid)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_event_outbox
              (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
               payload_json, priority, logout_scope, logout_sid, logout_client_ids,
               status, attempts, next_attempt_at_utc, event_delivered_at_utc, last_error_code)
            VALUES
              (gen_random_uuid(), @p, @pos, @a, 'SessionRevoked', now(), 1,
               json_build_object('sid', @sid)::text, 1, 'session', @sid, ARRAY['retail-web-local']::text[],
               'logout_paused', 1, now(), now(), 'client_logout_paused');
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("sid", sid);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task EnableAndroidBackchannelLogoutAsync(string cs)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            UPDATE public.identity_client_registrations
            SET backchannel_logout_uri = 'https://retail-receiver.sankrav.test/internal/identity/backchannel-logout'
            WHERE client_id = 'retail-android-local'
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<Guid> ReadIdAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT id FROM public.identity_event_outbox WHERE product=@p AND stream_position=@pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return (Guid)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<string> ReadStatusAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT status FROM public.identity_event_outbox WHERE product=@p AND stream_position=@pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return (string)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<string?> ReadErrorAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT last_error_code FROM public.identity_event_outbox WHERE product=@p AND stream_position=@pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return await cmd.ExecuteScalarAsync() as string;
    }

    private static async Task<int> CountStatusAsync(string cs, string product, string status)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT count(*) FROM public.identity_event_outbox WHERE product=@p AND status=@s", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("s", status);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }
}
