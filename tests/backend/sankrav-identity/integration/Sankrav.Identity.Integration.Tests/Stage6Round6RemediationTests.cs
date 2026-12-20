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
public sealed class Stage6Round6RemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // Medium #1: A sign-out claimed in the SAME batch as 99 rejected ordinary events MUST deliver its event,
    // send its backchannel logout, and commit status='delivered' immediately (not wait for all 99 bad events
    // to finish bisecting), AND all 99 bad ordinary events MUST still be quarantined (http_400).
    [Fact]
    public async Task MixedBatchWithRejectedOrdinaryEvents_DeliversUrgentSignOutImmediatelyAndQuarantinesBadOrdinary()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", 99, DateTimeOffset.UtcNow);
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-mixed-1", "retail-web-local", "retail", 1));
        await SignOutAsync(host, actorId, "sid-mixed-1");

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FaultMode = StubFaultMode.Delay;
        harness.Retail.InjectedDelay = TimeSpan.FromMilliseconds(35);
        harness.Retail.RejectEventTypes.Add(LifecycleEventTypes.ProfileChanged);

        var processor = CreateProcessor(harness, batchLimit: 100);
        var sw = Stopwatch.StartNew();
        var claimed = await processor.StartBackgroundBatchAsync(CancellationToken.None);
        Assert.Equal(100, claimed);

        // Urgent SessionRevoked (pos 100) MUST be accepted, logged out, and marked delivered in DB long before
        // the 99 rejected ordinary events finish bisecting (~7s at 35ms/call).
        await WaitForColumnAsync(
            db.DeployerConnectionString, "status", "retail", 100, "delivered", TimeSpan.FromSeconds(2));
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Mixed-batch sign-out waited {sw.Elapsed.TotalMilliseconds:F0}ms");
        Assert.Contains(harness.Retail.Envelopes, e => e.Events.Any(ev => ev.Type == LifecycleEventTypes.SessionRevoked));
        Assert.Single(harness.Retail.Logouts);

        // Wait for the remaining 99 ordinary events to finish bisecting; every one MUST be quarantined because
        // the consumer accepted the urgent event in the same batch.
        await processor.DrainInFlightAsync(CancellationToken.None);
        var quarantinedCount = await CountRowsByStatusAsync(db.DeployerConnectionString, "retail", "quarantined");
        Assert.Equal(99, quarantinedCount);
        Assert.Equal("http_400", await ReadColumnAsync(db.DeployerConnectionString, "last_error_code", "retail", 1));
    }

    // Medium #1 edge case: When the urgent event itself is rejected but ordinary events in the same batch succeed,
    // the healthy ordinary events deliver and only the bad urgent event is quarantined.
    [Fact]
    public async Task MixedBatchWithMalformedUrgentAndHealthyOrdinary_DeliversOrdinaryAndQuarantinesOnlyBadUrgent()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", 5, DateTimeOffset.UtcNow);
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-bad-urgent", "retail-web-local", "retail", 1));
        await SignOutAsync(host, actorId, "sid-bad-urgent");

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.RejectEventTypes.Add(LifecycleEventTypes.SessionRevoked);

        var processor = CreateProcessor(harness, batchLimit: 100);
        Assert.Equal(6, await processor.ProcessBatchAsync(CancellationToken.None));

        Assert.Equal("quarantined", await ReadColumnAsync(db.DeployerConnectionString, "status", "retail", 6));
        Assert.Equal("http_400", await ReadColumnAsync(db.DeployerConnectionString, "last_error_code", "retail", 6));
        Assert.Equal(5, await CountRowsByStatusAsync(db.DeployerConnectionString, "retail", "delivered"));
    }

    // Low #2: Default MaxInFlightPerProduct is 3 (2 standard slots + 1 reserved revocation slot), so a healthy
    // ordinary event (AccountEnabled) behind 100 rejected ProfileChanged events delivers quickly via slot 2.
    [Fact]
    public async Task DefaultMaxInFlightThree_DeliversHealthyOrdinaryEventBehindRejectedBatchQuickly()
    {
        Assert.Equal(3, new SessionsEventsOptions().MaxInFlightPerProduct);

        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var now = DateTimeOffset.UtcNow;

        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", 100, now.AddSeconds(-5));
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 101, LifecycleEventTypes.AccountEnabled, "{\"revision\":2}", 10, now));

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FaultMode = StubFaultMode.Delay;
        harness.Retail.InjectedDelay = TimeSpan.FromMilliseconds(35);
        harness.Retail.RejectEventTypes.Add(LifecycleEventTypes.ProfileChanged);

        await using var sp = new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(CreateProcessor(harness, batchLimit: 100))
            .BuildServiceProvider();
        using var svc = new EventDeliveryWorkerService(
            sp,
            Options.Create(new SessionsEventsOptions { FallbackPollSeconds = 60, CleanupIntervalSeconds = 600 }),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);

        var sw = Stopwatch.StartNew();
        await svc.StartAsync(CancellationToken.None);
        await WaitForColumnAsync(
            db.DeployerConnectionString, "status", "retail", 101, "delivered", TimeSpan.FromSeconds(2.5));
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2.5), $"Healthy AccountEnabled waited {sw.Elapsed.TotalMilliseconds:F0}ms");
        await svc.StopAsync(CancellationToken.None);
    }

    // Low #3: Setting MaxInFlightPerProduct = 1 strictly allows at most 1 in-flight delivery (never 2).
    [Fact]
    public async Task MaxInFlightOne_StrictlyLimitsProductToSingleConcurrentDelivery()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var now = DateTimeOffset.UtcNow;

        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 1, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":1}", 10, now));
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 2, LifecycleEventTypes.SessionRevoked, "{\"sid\":\"sid-cap-1\"}", 1, now));

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FaultMode = StubFaultMode.Delay;
        harness.Retail.InjectedDelay = TimeSpan.FromMilliseconds(500);

        var processor = CreateProcessor(harness, batchLimit: 1, maxInFlight: 1);
        Assert.Equal(1, await processor.StartBackgroundBatchAsync(CancellationToken.None));

        // While 1 batch is in flight and MaxInFlightPerProduct == 1, a second claim MUST return 0 (even for priority 1).
        Assert.Equal(0, await processor.StartBackgroundBatchAsync(CancellationToken.None));

        await processor.DrainInFlightAsync(CancellationToken.None);
        Assert.Equal(1, await processor.StartBackgroundBatchAsync(CancellationToken.None));
        await processor.DrainInFlightAsync(CancellationToken.None);
        Assert.Equal(2, await CountRowsByStatusAsync(db.DeployerConnectionString, "retail", "delivered"));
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

    private static LifecycleEventDeliveryProcessor CreateProcessor(
        WorkerTestHarness harness, int batchLimit, int? maxInFlight = null)
    {
        var opts = new SessionsEventsOptions { DeliveryBatchLimit = batchLimit, LeaseDurationSeconds = 60 };
        if (maxInFlight is not null)
        {
            opts.MaxInFlightPerProduct = maxInFlight.Value;
        }

        return new LifecycleEventDeliveryProcessor(
            harness.Database,
            harness.Dispatcher,
            Options.Create(opts),
            TimeProvider.System,
            NullLogger<LifecycleEventDeliveryProcessor>.Instance);
    }

    private static async Task SignOutAsync(IdentityHostFactory host, Guid actorId, string sid)
    {
        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        Assert.False((await sessions.SignOutSessionAsync(actorId, sid, "sign_out_here", default)).IsError);
    }

    private static async Task WaitForColumnAsync(
        string cs, string col, string product, long pos, string expected, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow.Add(timeout);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (string.Equals(await ReadColumnAsync(cs, col, product, pos), expected, StringComparison.Ordinal))
            {
                return;
            }

            await Task.Delay(30);
        }

        Assert.Equal(expected, await ReadColumnAsync(cs, col, product, pos));
    }

    private static async Task<string?> ReadColumnAsync(string cs, string col, string product, long pos)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            $"SELECT {col} FROM public.identity_event_outbox WHERE product=@p AND stream_position=@pos", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("pos", pos);
        return await cmd.ExecuteScalarAsync() as string;
    }

    private static async Task<int> CountRowsByStatusAsync(string cs, string product, string status)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT count(*)::int FROM public.identity_event_outbox WHERE product=@p AND status=@s", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("s", status);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }
}
