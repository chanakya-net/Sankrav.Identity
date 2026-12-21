using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round2DeliveryTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // High #1: Normal origin-excluded logouts & repaired orphan tombstones get real, persisted, unique positions
    // so subsequent revocations never collide with or get skipped past a resumed snapshot cursor.
    [Fact]
    public async Task Snapshot_OriginExcludedAndRepairedTombstones_UseRealPersistedPositionsWithoutCollision()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-origin-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-real-2", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-real-3", "retail-web-local", "retail", 1));

        // 1. Origin-excluded logout (retail initiates termination -> pre-settled real position 1, no echo).
        using (var scope = host.Services.CreateScope())
        {
            var backend = scope.ServiceProvider.GetRequiredService<IBackendSessionService>();
            var term = await backend.TerminateAsync("retail", new Binding(actorId.ToString("D"), "sid-origin-1"), default);
            Assert.False(term.IsError);
        }

        var page1 = await FetchSnapshotAsync(host, http, after: 0);
        var originItem = Assert.Single(page1.Items);
        Assert.Equal("sid-origin-1", originItem.RevokedSid);
        Assert.Equal(1L, originItem.Position);

        // 2. Real revocation MUST take position 2 (never collide with position 1) and be visible from after=1.
        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-real-2", "sign_out_here", default)).IsError);
        }

        var page2 = await FetchSnapshotAsync(host, http, after: originItem.Position);
        var real2Item = Assert.Single(page2.Items);
        Assert.Equal("sid-real-2", real2Item.RevokedSid);
        Assert.Equal(2L, real2Item.Position);

        // 3. Delete outbox row for sid-real-2 (orphan tombstone) -> Snapshot repairs it with real position 3,
        //    and the NEXT real revocation takes position 4 (zero collision when resuming from after=3).
        await DeleteOutboxRowByPositionAsync(db.DeployerConnectionString, "retail", 2);
        var repairedPage = await FetchSnapshotAsync(host, http, after: 1);
        var repairedItem = Assert.Single(repairedPage.Items);
        Assert.Equal("sid-real-2", repairedItem.RevokedSid);
        Assert.Equal(3L, repairedItem.Position);

        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-real-3", "sign_out_here", default)).IsError);
        }

        var page3 = await FetchSnapshotAsync(host, http, after: repairedItem.Position);
        var real3Item = Assert.Single(page3.Items);
        Assert.Equal("sid-real-3", real3Item.RevokedSid);
        Assert.Equal(4L, real3Item.Position);
    }

    // High #2: One bad event in a 20-event batch uses binary halving with lease renewal & incremental progress
    // saving, delivering all 19 good events with 0 duplicates and quarantining only the 1 bad event.
    [Fact]
    public async Task BadEventInBatch_BisectsWithLeaseRenewalAndProgress_ZeroDuplicates()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var now = DateTimeOffset.UtcNow;

        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", profileCount: 20, now);
        var badId = await ReadOutboxIdAtPositionAsync(db.DeployerConnectionString, "retail", 13);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, leaseDurationSeconds: 3);
        worker.Retail.FaultMode = StubFaultMode.Delay;
        worker.Retail.InjectedDelay = TimeSpan.FromMilliseconds(100);
        worker.Retail.RejectEventId = badId.ToString("D");

        // Run a competing worker mid-bisect to prove lease renewal & progress saves prevent duplicate delivery.
        var first = worker.Processor.ProcessBatchAsync(default);
        await Task.Delay(1200);
        var rivalCount = await worker.Processor.ProcessBatchAsync(default);
        var processed = await first;

        Assert.Equal(20, processed);
        Assert.Equal(0, rivalCount);
        Assert.Equal(19, worker.Retail.SeenEventIds.Count);
        Assert.Equal(0, worker.Retail.DuplicateEventHits);
        Assert.Equal("quarantined", await ReadOutboxStatusByIdAsync(db.DeployerConnectionString, badId));
        Assert.Equal(19, await CountOutboxStatusAsync(db.DeployerConnectionString, "retail", "delivered"));

        var totalCalls = worker.Retail.Envelopes.Count + worker.Retail.RejectedRequests;
        Assert.True(totalCalls <= 14, $"Expected O(log N) bisection calls (<=14), saw {totalCalls}.");
    }

    // Medium #3: When a product returns HTTP 400 to EVERY event in a batch, revocations are NOT quarantined;
    // they stay pending and deliver automatically when the product recovers.
    [Fact]
    public async Task EndpointWide400_RetriesRevocationsWithoutQuarantineAndDeliversOnRecovery()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var now = clock.GetUtcNow();

        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 1, LifecycleEventTypes.SessionRevoked, "{\"sid\":\"sid-all400\"}", 1, now));
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 2, LifecycleEventTypes.AccountEnabled, "{\"revision\":2}", 10, now));
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 3, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":3}", 10, now));

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);
        worker.Retail.FaultMode = StubFaultMode.RejectMalformed;
        Assert.Equal(3, await worker.Processor.ProcessBatchAsync(default));

        for (long pos = 1; pos <= 3; pos++)
        {
            Assert.Equal("pending", await ReadOutboxStatusAtPosAsync(db.DeployerConnectionString, "retail", pos));
            Assert.Equal("http_400_all_failed", await ReadOutboxErrorAtPosAsync(db.DeployerConnectionString, "retail", pos));
        }

        worker.Retail.FaultMode = StubFaultMode.None;
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(3, await worker.Processor.ProcessBatchAsync(default));
        for (long pos = 1; pos <= 3; pos++)
        {
            Assert.Equal("delivered", await ReadOutboxStatusAtPosAsync(db.DeployerConnectionString, "retail", pos));
        }

        Assert.Single(worker.Retail.Envelopes);
    }

    // Medium #4: Pausing logout keeps event delivered ONCE across 1 hour of cycles with clear lag alert,
    // and resuming immediately sends logout without re-posting the event.
    [Fact]
    public async Task PausedLogout_NoDuplicateEventAcrossOneHour_AndImmediateResume()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-pause-hr", "retail-web-local", "retail", 1));
        using (var scope = host.Services.CreateScope())
        {
            var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
            var pause = await admin.SetDeliveryControlAsync(
                DeliveryControlScopes.ClientLogout, "retail-web-local", false, "ops", "Pause", default);
            Assert.False(pause.IsError);
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-pause-hr", "sign_out_here", default)).IsError);
        }

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);
        Assert.Empty(worker.Retail.Logouts);

        for (var i = 0; i < 4; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(15));
            Assert.Equal(0, await worker.Processor.ProcessBatchAsync(default));
            Assert.Empty(await worker.Processor.CheckLagAndAlertAsync(default));
        }

        Assert.Single(worker.Retail.Envelopes);

        using (var scope = host.Services.CreateScope())
        {
            var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
            var resume = await admin.SetDeliveryControlAsync(
                DeliveryControlScopes.ClientLogout, "retail-web-local", true, "ops", "Resume", default);
            Assert.False(resume.IsError);
        }

        await using var resumed = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock, existingRetail: worker.Retail);
        Assert.Equal(1, await resumed.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);
        Assert.Single(worker.Retail.Logouts);
        Assert.Equal("delivered", await ReadOutboxStatusAtPosAsync(db.DeployerConnectionString, "retail", 1));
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

    private static async Task<Snapshot> FetchSnapshotAsync(IdentityHostFactory host, HttpClient http, long after)
    {
        using var scope = host.Services.CreateScope();
        var creds = scope.ServiceProvider.GetRequiredService<IServiceCredentialProvider>();
        var key = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        using var req = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/snapshot?after={after}&limit=50");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
        using var res = await http.SendAsync(req);
        res.EnsureSuccessStatusCode();
        return JsonSerializer.Deserialize(await res.Content.ReadAsStringAsync(), ContractJson.Default.Snapshot)!;
    }

    private static async Task DeleteOutboxRowByPositionAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "DELETE FROM public.identity_event_outbox WHERE product = @p AND stream_position = @pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<Guid> ReadOutboxIdAtPositionAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT id FROM public.identity_event_outbox WHERE product = @p AND stream_position = @pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return (Guid)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<string> ReadOutboxStatusByIdAsync(string cs, Guid id)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT status FROM public.identity_event_outbox WHERE id = @id", conn);
        cmd.Parameters.AddWithValue("id", id);
        return (string)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<string> ReadOutboxStatusAtPosAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT status FROM public.identity_event_outbox WHERE product = @p AND stream_position = @pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return (string)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<string?> ReadOutboxErrorAtPosAsync(string cs, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT last_error_code FROM public.identity_event_outbox WHERE product = @p AND stream_position = @pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return await cmd.ExecuteScalarAsync() as string;
    }

    private static async Task<int> CountOutboxStatusAsync(string cs, string product, string status)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT count(*) FROM public.identity_event_outbox WHERE product = @p AND status = @s", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("s", status);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }
}
