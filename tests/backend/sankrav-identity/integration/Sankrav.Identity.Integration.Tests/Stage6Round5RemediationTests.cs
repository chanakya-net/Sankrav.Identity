using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round5RemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // Medium #1: After the worker's LISTEN connection drops and reconnects, caches are cleared immediately so
    // a signing key denied during the disconnect gap is NOT used (does not wait 30s for cache expiry).
    [Fact]
    public async Task WorkerReconnect_ClearsCachesAndRefusesKeyDeniedDuringDisconnectGap()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-rc-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-rc-2", "retail-web-local", "retail", 1));

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        await using var sp = BuildWorkerServices(harness);
        using var svc = CreateRunningWorker(sp, fallbackPollSeconds: 60);

        await svc.StartAsync(CancellationToken.None);
        await Task.Delay(300);

        // 1. Warm the 30s signing key & endpoint caches with a delivered sign-out.
        await SignOutAsync(host, actorId, "sid-rc-1");
        await WaitForColumnAsync(db.DeployerConnectionString, "status", "retail", 1, "delivered", TimeSpan.FromSeconds(2));
        Assert.Single(harness.Retail.Envelopes);

        // 2. Kill the worker's PostgreSQL LISTEN connection, then deny the active key during the 2s reconnect gap!
        var dbName = new NpgsqlConnectionStringBuilder(db.WorkerRuntimeConnectionString).Database!;
        var killed = await TerminateWorkerConnectionsAsync(fixture.AdminConnectionString, dbName);
        Assert.True(killed >= 1);
        await Task.Delay(150);

        using (var scope = host.Services.CreateScope())
        {
            var keys = scope.ServiceProvider.GetRequiredService<IEventSigningKeyManager>();
            var activeKid = (await keys.ListKeysAsync(default)).Single(k => k.State == "Current").KeyId;
            Assert.False((await keys.DenyKeyAsync(activeKid, null, "ops:gap", default)).IsError);
        }

        // 3. Wait past the 2s reconnect delay so LISTEN re-establishes and runs catch-up invalidation.
        await Task.Delay(2600);

        // 4. Sign out session 2 -> MUST immediately refuse the denied key (not wait 30s for TTL)!
        await SignOutAsync(host, actorId, "sid-rc-2");
        await WaitForColumnAsync(
            db.DeployerConnectionString, "last_error_code", "retail", 2, "signing_key_unavailable", TimeSpan.FromSeconds(2));
        Assert.Single(harness.Retail.Envelopes);
        await svc.StopAsync(CancellationToken.None);
    }

    // Medium #2: 200 rejected ordinary events bisecting for a product MUST NOT delay an urgent sign-out on the same product.
    [Fact]
    public async Task RejectedOrdinaryEvents_DoNotDelayUrgentSignOutForSameProduct()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", 200, DateTimeOffset.UtcNow);
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-urgent-1", "retail-web-local", "retail", 1));

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        harness.Retail.FaultMode = StubFaultMode.Delay;
        harness.Retail.InjectedDelay = TimeSpan.FromMilliseconds(50);
        harness.Retail.RejectEventTypes.Add(LifecycleEventTypes.ProfileChanged);

        await using var sp = BuildWorkerServices(harness, batchLimit: 100);
        using var svc = CreateRunningWorker(sp, fallbackPollSeconds: 60);

        await svc.StartAsync(CancellationToken.None);
        await WaitUntilAsync(() => harness.Retail.RejectedRequests >= 3, TimeSpan.FromSeconds(3));

        // 200 rejected ProfileChanged events are bisecting; trigger an urgent SessionRevoked now!
        var sw = Stopwatch.StartNew();
        await SignOutAsync(host, actorId, "sid-urgent-1");
        await WaitForColumnAsync(db.DeployerConnectionString, "status", "retail", 201, "delivered", TimeSpan.FromSeconds(2));
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1.5), $"Urgent sign-out waited {sw.Elapsed.TotalMilliseconds:F0}ms");
        Assert.Contains(harness.Retail.Envelopes, e => e.Events.Any(ev => ev.Type == LifecycleEventTypes.SessionRevoked));
        Assert.Single(harness.Retail.Logouts);

        await svc.StopAsync(CancellationToken.None);
    }

    // Low: Host /.well-known/event-jwks clears immediately when a key is denied out-of-band (CLI / another replica)
    // via PostgreSQL LISTEN/NOTIFY, and advertises a short Cache-Control max-age (30s, not 300s).
    [Fact]
    public async Task HostEventJwks_InvalidatesImmediatelyViaPostgresNotifyAndUsesShortCacheControl()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();

        // 1. Warm the Host EventJwksCache and inspect Cache-Control.
        using var initialResp = await http.GetAsync("/.well-known/event-jwks");
        Assert.Equal(HttpStatusCode.OK, initialResp.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(30), initialResp.Headers.CacheControl?.MaxAge);
        var initialBody = await initialResp.Content.ReadAsStringAsync();
        Assert.Contains("ekid-local-2026-01", initialBody, StringComparison.Ordinal);

        // Give ClientRegistryNotificationListener a moment to ensure LISTEN is active.
        await Task.Delay(250);

        // 2. Deny the event key out-of-band using a fresh EventSigningKeyStore (simulating CLI / another replica).
        await using var cliDs = NpgsqlDataSource.Create(db.DeployerConnectionString);
        var cliStore = new EventSigningKeyStore(cliDs, Options.Create(new OidcServerOptions()), TimeProvider.System);
        var denied = await cliStore.DenyKeyAsync("ekid-local-2026-01", null, "cli:ops", default);
        Assert.False(denied.IsError);

        // 3. Host's /.well-known/event-jwks MUST drop the denied key within 2s (NOT wait 30s for cache expiry!).
        var sw = Stopwatch.StartNew();
        var deadline = DateTimeOffset.UtcNow.AddSeconds(2);
        var body = initialBody;
        while (DateTimeOffset.UtcNow < deadline)
        {
            body = await http.GetStringAsync("/.well-known/event-jwks");
            if (!body.Contains("ekid-local-2026-01", StringComparison.Ordinal))
            {
                break;
            }

            await Task.Delay(40);
        }

        sw.Stop();
        Assert.DoesNotContain("ekid-local-2026-01", body, StringComparison.Ordinal);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Event JWKS took {sw.Elapsed.TotalMilliseconds:F0}ms to drop denied key");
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

    private static ServiceProvider BuildWorkerServices(WorkerTestHarness harness, int? batchLimit = null)
    {
        var processor = batchLimit is null
            ? harness.Processor
            : new LifecycleEventDeliveryProcessor(
                harness.Database,
                harness.Dispatcher,
                Options.Create(new SessionsEventsOptions
                {
                    DeliveryBatchLimit = batchLimit.Value,
                    LeaseDurationSeconds = 60,
                }),
                TimeProvider.System,
                NullLogger<LifecycleEventDeliveryProcessor>.Instance);
        return new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(processor)
            .BuildServiceProvider();
    }

    private static EventDeliveryWorkerService CreateRunningWorker(IServiceProvider sp, int fallbackPollSeconds) =>
        new(
            sp,
            Options.Create(new SessionsEventsOptions
            {
                FallbackPollSeconds = fallbackPollSeconds,
                CleanupIntervalSeconds = 600,
                PausedLogoutRecheckSeconds = 60,
            }),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);

    private static async Task SignOutAsync(IdentityHostFactory host, Guid actorId, string sid)
    {
        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        Assert.False((await sessions.SignOutSessionAsync(actorId, sid, "sign_out_here", default)).IsError);
    }

    private static async Task<int> TerminateWorkerConnectionsAsync(string adminCs, string dbName)
    {
        await using var conn = new NpgsqlConnection(adminCs);
        await conn.OpenAsync();
        const string sql = """
            SELECT count(*)::int
            FROM (
              SELECT pg_terminate_backend(pid)
              FROM pg_stat_activity
              WHERE datname = @db
                AND pid <> pg_backend_pid()
                AND usename = 'identity_worker_runtime'
            ) t
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("db", dbName);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow.Add(timeout);
        while (DateTimeOffset.UtcNow < deadline && !predicate())
        {
            await Task.Delay(30);
        }

        Assert.True(predicate(), "Timed out waiting for condition.");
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
}
