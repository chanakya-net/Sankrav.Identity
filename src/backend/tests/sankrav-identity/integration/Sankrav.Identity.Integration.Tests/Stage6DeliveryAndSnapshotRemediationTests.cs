using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6DeliveryAndSnapshotRemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // High #1: One-hour outage never quarantines transient 503 revocations; alerts persist; replay resets attempts.
    [Fact]
    public async Task OneHourOutage_NeverQuarantinesTransientRevocation_AndReplayResetsAttempts()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 1, LifecycleEventTypes.SessionRevoked, "{\"sid\":\"sid-outage\"}", 1, clock.GetUtcNow()));

        worker.Retail.FaultMode = StubFaultMode.FailNextCount;
        worker.Retail.RemainingFailures = 100;
        for (var attempt = 0; attempt < 25; attempt++)
        {
            Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
            clock.Advance(TimeSpan.FromMinutes(6));
        }

        var lag = await worker.Processor.CheckLagAndAlertAsync(default);
        var retailLag = Assert.Single(lag);
        Assert.Equal(1L, retailLag.PendingCount);
        Assert.Equal(0L, retailLag.QuarantinedCount);
        Assert.True(retailLag.OldestAgeSeconds > 3600);

        worker.Retail.FaultMode = StubFaultMode.None;
        worker.Retail.RemainingFailures = 0;
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);

        await AssertQuarantineAlertAndReplayResetsAttemptsAsync(db, host, worker, actorId, clock.GetUtcNow());
    }

    // High #2: One HTTP 400 isolates only the offending event without quarantining batch-mates.
    [Fact]
    public async Task SingleBadRequest_IsolatesOffendingEventWithoutQuarantiningBatch()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var now = DateTimeOffset.UtcNow;
        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", 10, now);
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 11, LifecycleEventTypes.SessionRevoked, "{\"sid\":\"sid-ok\"}", 1, now));
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 12, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":99}", 10, now));

        var badEventId = await ReadOutboxIdAsync(db.DeployerConnectionString, "retail", 12);
        worker.Retail.RejectEventId = badEventId.ToString("D");

        Assert.Equal(12, await worker.Processor.ProcessBatchAsync(default));
        Assert.Equal(11, worker.Retail.Envelopes.Sum(e => e.Events.Length));
        Assert.Equal("quarantined", await ReadOutboxStatusAsync(db.DeployerConnectionString, "retail", 12));
        Assert.Equal("delivered", await ReadOutboxStatusAsync(db.DeployerConnectionString, "retail", 11));
    }

    // High #3: Slow product (Garage 3s delay) never delays Retail revocation delivery.
    [Fact]
    public async Task SlowProductDelay_DoesNotBlockOtherProductRevocation()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        harness.Garage.FaultMode = StubFaultMode.Delay;
        harness.Garage.InjectedDelay = TimeSpan.FromSeconds(3);
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "garage", 1, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, DateTimeOffset.UtcNow));

        var sc = new ServiceCollection();
        sc.AddSingleton(harness.Database);
        sc.AddSingleton(harness.Dispatcher);
        sc.AddSingleton(harness.Processor);
        await using var sp = sc.BuildServiceProvider();
        using var svc = new EventDeliveryWorkerService(
            sp,
            Options.Create(new SessionsEventsOptions { CleanupIntervalSeconds = 60 }),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);

        await svc.StartAsync(CancellationToken.None);
        await Task.Delay(200);

        var sw = Stopwatch.StartNew();
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 1, LifecycleEventTypes.SessionRevoked, "{\"sid\":\"sid-fast\"}", 1, DateTimeOffset.UtcNow));
        svc.SignalWake();

        var deadline = DateTimeOffset.UtcNow.AddSeconds(2);
        while (harness.Retail.Envelopes.IsEmpty && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(25);
        }

        sw.Stop();
        Assert.Single(harness.Retail.Envelopes);
        Assert.True(sw.Elapsed < TimeSpan.FromMilliseconds(1500), $"Retail delayed by slow Garage: {sw.Elapsed.TotalMilliseconds}ms");
        await svc.StopAsync(CancellationToken.None);
    }

    // High #4: Snapshot returns orphan tombstones even when outbox rows are deleted; day-8 cleanup keeps outbox rows.
    [Fact]
    public async Task Snapshot_ReturnsOrphanTombstonesAndCleanupRespects37DayRetention()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await SeedAndRevokeTwoSessionsAsync(db.DeployerConnectionString, host, actorId);
        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);
        Assert.Equal(2, await worker.Processor.ProcessBatchAsync(default));

        clock.Advance(TimeSpan.FromDays(8));
        var day8Clean = await worker.Processor.CleanupExpiredAsync(default);
        Assert.Equal(0, day8Clean.DeletedOutboxRows);
        Assert.Equal(0, day8Clean.DeletedTombstones);

        await DeleteAllOutboxRowsAsync(db.DeployerConnectionString, "retail");
        var sids = await FetchSnapshotRevokedSidsAsync(host, http);
        Assert.Contains("sid-tomb-1", sids);
        Assert.Contains("sid-tomb-2", sids);
    }

    // Medium #7, #11, #13: Paused logout preserved until resumed; session expiry emits event; only bound logout clients get token.
    [Fact]
    public async Task PausedLogoutPreserved_SessionExpiryEmitsEvent_AndOnlyBoundLogoutClientsReceiveToken()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await SetLogoutControlAsync(host, "retail-web-local", enabled: false, "Maintenance");
        await SeedExpiredSessionWithMixedBindingsAsync(db.DeployerConnectionString, actorId, "sid-exp-1");
        using (var scope = host.Services.CreateScope())
        {
            var swept = await scope.ServiceProvider.GetRequiredService<ISessionExpirySweeper>().ExpireDueSessionsAsync(default);
            Assert.False(swept.IsError);
            Assert.Equal(1, swept.Value);
        }

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);
        Assert.Empty(worker.Retail.Logouts);
        Assert.Equal("logout_paused", await ReadOutboxStatusAsync(db.DeployerConnectionString, "retail", 1));
        Assert.Equal(0, await worker.Processor.ProcessBatchAsync(default));
        Assert.Empty(await worker.Processor.CheckLagAndAlertAsync(default));

        await SetLogoutControlAsync(host, "retail-web-local", enabled: true, "Resumed");

        await using var resumedWorker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        Assert.Equal(1, await resumedWorker.Processor.ProcessBatchAsync(default));
        Assert.Empty(resumedWorker.Retail.Envelopes);
        var logout = Assert.Single(resumedWorker.Retail.Logouts);
        Assert.Equal("retail-web-local", logout.ClientId);
        Assert.Equal("sid-exp-1", logout.Sid);
        Assert.Equal("delivered", await ReadOutboxStatusAsync(db.DeployerConnectionString, "retail", 1));
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host, string WorkerSecrets)> CreateStackAsync()
    {
        var hostSecrets = Path.Combine(_tempDir, $"h-{Guid.NewGuid():N}.json");
        var workerSecrets = Path.Combine(_tempDir, $"w-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(
            seedFixtures: true, hostSecretsPath: hostSecrets, workerSecretsPath: workerSecrets);
        var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host, workerSecrets);
    }

    private static async Task AssertQuarantineAlertAndReplayResetsAttemptsAsync(
        ProvisionedDatabase db,
        IdentityHostFactory host,
        WorkerTestHarness worker,
        Guid actorId,
        DateTimeOffset now)
    {
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 2, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":3}", 10, now));
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 3, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":4}", 10, now));
        var badId = await ReadOutboxIdAsync(db.DeployerConnectionString, "retail", 2);
        worker.Retail.RejectEventId = badId.ToString("D");
        Assert.Equal(2, await worker.Processor.ProcessBatchAsync(default));

        var afterQuarantine = await worker.Processor.CheckLagAndAlertAsync(default);
        Assert.Equal(1L, Assert.Single(afterQuarantine).QuarantinedCount);

        using var scope = host.Services.CreateScope();
        var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
        Assert.False((await admin.ReplayAsync("retail", 2, 2, "ops:test", default)).IsError);
        Assert.Equal(0, await ReadOutboxAttemptsAsync(db.DeployerConnectionString, "retail", 2));
    }

    private static async Task SeedAndRevokeTwoSessionsAsync(string cs, IdentityHostFactory host, Guid actorId)
    {
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-tomb-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-tomb-2", "retail-web-local", "retail", 1));
        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-tomb-1", "sign_out_here", default)).IsError);
        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-tomb-2", "sign_out_here", default)).IsError);
    }

    private static async Task DeleteAllOutboxRowsAsync(string cs, string product)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var del = new NpgsqlCommand("DELETE FROM public.identity_event_outbox WHERE product=@p", conn);
        del.Parameters.AddWithValue("p", product);
        await del.ExecuteNonQueryAsync();
    }

    private static async Task<HashSet<string>> FetchSnapshotRevokedSidsAsync(IdentityHostFactory host, HttpClient http)
    {
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var key = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/snapshot?after=0&limit=10");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
        var resp = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var snap = JsonSerializer.Deserialize(await resp.Content.ReadAsStringAsync(), ContractJson.Default.Snapshot)!;
        return snap.Items.Where(i => i.RevokedSid is not null).Select(i => i.RevokedSid!).ToHashSet(StringComparer.Ordinal);
    }

    private static async Task SetLogoutControlAsync(
        IdentityHostFactory host,
        string clientId,
        bool enabled,
        string reason)
    {
        using var scope = host.Services.CreateScope();
        var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
        var res = await admin.SetDeliveryControlAsync(
            DeliveryControlScopes.ClientLogout, clientId, enabled, "ops:test", reason, default);
        Assert.False(res.IsError);
    }

    private static async Task SeedExpiredSessionWithMixedBindingsAsync(string cs, Guid actorId, string sid)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            VALUES (@sid, @a, now() - interval '20 days', ARRAY['password']::text[], 'remembered', 'Old',
              now() - interval '20 days', now() - interval '15 days',
              now() - interval '1 hour', now() + interval '70 days', 1);

            INSERT INTO public.identity_session_client_bindings
              (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
               logout_delivery_needed, created_at_utc, last_issued_at_utc)
            VALUES
              (@sid, 'retail-web-local', 'retail', @a, now() - interval '20 days', 'password', 1, true, now(), now()),
              (@sid, 'retail-android-local', 'retail', @a, now() - interval '20 days', 'password', 1, false, now(), now());
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("sid", sid);
        cmd.Parameters.AddWithValue("a", actorId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<Guid> ReadOutboxIdAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT id FROM public.identity_event_outbox WHERE product=@p AND stream_position=@pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return (Guid)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<string> ReadOutboxStatusAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT status FROM public.identity_event_outbox WHERE product=@p AND stream_position=@pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return (string)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<int> ReadOutboxAttemptsAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT attempts FROM public.identity_event_outbox WHERE product=@p AND stream_position=@pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }
}
