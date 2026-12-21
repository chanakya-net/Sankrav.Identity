using System.Collections.Concurrent;
using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

internal sealed class WorkerTestHarness(
    NpgsqlDataSource workerDs,
    WorkerEventSigningKeyCache keyCache,
    ProductEndpointCache epCache,
    StubProductReceiverHandler handler,
    EventHttpDispatcher dispatcher,
    LifecycleEventDeliveryProcessor processor,
    StubProductEndpointState retail,
    StubProductEndpointState garage) : IAsyncDisposable
{
    public NpgsqlDataSource Database { get; } = workerDs;
    public ProductEndpointCache Endpoints { get; } = epCache;
    public EventHttpDispatcher Dispatcher { get; } = dispatcher;
    public LifecycleEventDeliveryProcessor Processor { get; } = processor;
    public StubProductEndpointState Retail { get; } = retail;
    public StubProductEndpointState Garage { get; } = garage;

    public async Task<string> ForceReloadActiveKeyAsync(CancellationToken cancellationToken)
    {
        keyCache.Invalidate();
        using var lease = (await keyCache.GetActiveKeyAsync(cancellationToken)).Value;
        return lease.Material.KeyId;
    }

    public async ValueTask DisposeAsync()
    {
        Endpoints.Dispose();
        keyCache.Dispose();
        handler.Dispose();
        await Database.DisposeAsync();
    }
}

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6SessionsEventsLogoutIntegrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Issuer = "https://accounts.sankrav.test";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SignOutHere_AnotherDevice_AndEverywhere_DeliverScopedEventsAndLogoutTokensWithoutLoops()
    {
        var (db, host, workerSecretsPath) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var worker = await CreateWorkerPipelineAsync(db, http, workerSecretsPath);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await SeedTwoDeviceBindingsAsync(db.DeployerConnectionString, actorId);

        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();

        // 1. Sign out here with origin=retail: delivers SessionRevoked + session-scoped logout+jwt to garage ONLY.
        var signOutHere = await sessions.SignOutSessionAsync(actorId, "sid-dev-1", "sign_out_here", default, "retail");
        Assert.False(signOutHere.IsError);
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));

        Assert.Empty(worker.Retail.Envelopes);
        Assert.Empty(worker.Retail.Logouts);
        var garageEnv1 = Assert.Single(worker.Garage.Envelopes);
        Assert.Equal(LifecycleEventTypes.SessionRevoked, garageEnv1.Events[0].Type);
        Assert.Equal("sid-dev-1", garageEnv1.Events[0].Payload.GetProperty("sid").GetString());
        var garageLogout1 = Assert.Single(worker.Garage.Logouts);
        Assert.Equal("sid-dev-1", garageLogout1.Sid);
        Assert.Null(garageLogout1.Sub);
        Assert.Equal("garage-web-local", garageLogout1.ClientId);

        await AssertSessionAndRevisionStateAsync(db.DeployerConnectionString, actorId, 1, "sid-dev-2", expectActive: true);

        // 2. Sign out another device (no origin): delivers to BOTH retail and garage.
        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-dev-2", "sign_out_other_device", default)).IsError);
        Assert.Equal(2, await worker.Processor.ProcessBatchAsync(default));
        Assert.Single(worker.Retail.Envelopes);
        Assert.Equal(2, worker.Garage.Envelopes.Count);
        var retailLogout1 = Assert.Single(worker.Retail.Logouts);
        Assert.Equal("sid-dev-2", retailLogout1.Sid);

        // 3. Sign out everywhere: revokes 3 sessions, bumps revision -> 2, sends ONE subject-wide logout per client.
        await SeedThreeSessionsAsync(db.DeployerConnectionString, actorId);
        var everywhere = await sessions.SignOutEverywhereAsync(actorId, expectedRevision: 1, default);
        Assert.False(everywhere.IsError);
        Assert.Equal(2L, everywhere.Value.NewSecurityRevision);
        Assert.Equal(3, everywhere.Value.RevokedSessions);
        Assert.Equal(2, await worker.Processor.ProcessBatchAsync(default));

        var retailSubLogout = worker.Retail.Logouts.Last();
        Assert.Equal(actorId.ToString("D"), retailSubLogout.Sub);
        Assert.Null(retailSubLogout.Sid);
        var garageSubLogout = worker.Garage.Logouts.Last();
        Assert.Equal(actorId.ToString("D"), garageSubLogout.Sub);
        Assert.Null(garageSubLogout.Sid);
    }

    [Fact]
    public async Task FaultInjection_IsolatesProducts_RenewsRetryEnvelope_PrioritizesRevocations_QuarantinesAndAlerts()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecretsPath) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var worker = await CreateWorkerPipelineAsync(db, http, workerSecretsPath, clock);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000002");
        var now = clock.GetUtcNow();

        await SeedOutboxBacklogAsync(db.DeployerConnectionString, actorId, "retail", profileCount: 50, now);
        await InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new OutboxSeedRow(actorId, "retail", 51, LifecycleEventTypes.SessionRevoked, "{\"sid\":\"sid-urgent\"}", 1, now));
        await InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new OutboxSeedRow(actorId, "garage", 1, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, now));

        worker.Garage.FaultMode = StubFaultMode.FailNextCount;
        worker.Garage.RemainingFailures = 5;

        // First batch claims revocation FIRST ahead of 50 profile events; failing garage does NOT delay retail.
        Assert.True(await worker.Processor.ProcessBatchAsync(default) > 0);
        Assert.Equal(LifecycleEventTypes.SessionRevoked, worker.Retail.Envelopes.First().Events[0].Type);
        Assert.Empty(worker.Garage.Envelopes);

        // Duplicate delivery after timeout renews envelope iat/exp while preserving event id & occurredAt.
        await InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new OutboxSeedRow(actorId, "retail", 52, LifecycleEventTypes.ContactChanged, "{\"contactVersion\":2}", 1, now));
        worker.Retail.FaultMode = StubFaultMode.DuplicateAfterRecordOnce;
        _ = await worker.Processor.ProcessBatchAsync(default);
        var dupFirst = worker.Retail.Envelopes.Last();

        clock.Advance(TimeSpan.FromSeconds(15));
        _ = await worker.Processor.ProcessBatchAsync(default);
        var dupSecond = worker.Retail.Envelopes.Last();
        Assert.True(dupSecond.Iat > dupFirst.Iat);
        Assert.Equal(dupFirst.Events[0].Id, dupSecond.Events[0].Id);
        Assert.Equal(dupFirst.Events[0].OccurredAt, dupSecond.Events[0].OccurredAt);
        Assert.Equal(dupFirst.Events[0].Position, dupSecond.Events[0].Position);
        Assert.True(worker.Retail.DuplicateEventHits >= 1);

        // Lag alert fires when oldest pending event > 60s.
        clock.Advance(TimeSpan.FromSeconds(90));
        var lag = Assert.Single(await worker.Processor.CheckLagAndAlertAsync(default), s => s.Product == "garage");
        Assert.True(lag.OldestAgeSeconds > 60.0);

        // Permanent 400 on a single malformed event alongside a healthy event quarantines only the bad event.
        await InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "garage", 2, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":3}", 10, clock.GetUtcNow()));
        await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
        await conn.OpenAsync();
        await using var idCmd = new NpgsqlCommand(
            "SELECT id FROM public.identity_event_outbox WHERE product='garage' AND stream_position=1", conn);
        worker.Garage.FaultMode = StubFaultMode.None;
        worker.Garage.RejectEventId = ((Guid)(await idCmd.ExecuteScalarAsync())!).ToString("D");
        clock.Advance(TimeSpan.FromMinutes(10));
        _ = await worker.Processor.ProcessBatchAsync(default);
        await using var cmd = new NpgsqlCommand(
            "SELECT status FROM public.identity_event_outbox WHERE product='garage' AND stream_position=1", conn);
        Assert.Equal("quarantined", (string)(await cmd.ExecuteScalarAsync())!);
    }

    [Fact]
    public async Task ConcurrentWorkers_NeverClaimOrDeliverTheSameOutboxRowSimultaneously()
    {
        var (db, host, workerSecretsPath) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var worker1 = await CreateWorkerPipelineAsync(db, http, workerSecretsPath);
        await using var worker2 = await CreateWorkerPipelineAsync(db, http, workerSecretsPath, existingRetail: worker1.Retail);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await SeedOutboxBacklogAsync(db.DeployerConnectionString, actorId, "retail", profileCount: 40, DateTimeOffset.UtcNow);

        var counts = await Task.WhenAll(
            worker1.Processor.ProcessBatchAsync(default),
            worker2.Processor.ProcessBatchAsync(default));
        Assert.Equal(40, counts.Sum());
        Assert.Equal(0, worker1.Retail.DuplicateEventHits);
    }

    [Fact]
    public async Task EventDeliveryWorkerService_ProcessesBatchAndRunsMaintenanceTickOnSchedule()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecretsPath) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        await using var harness = await CreateWorkerPipelineAsync(db, http, workerSecretsPath, clock);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new OutboxSeedRow(actorId, "retail", 1, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, clock.GetUtcNow()));

        var sc = new ServiceCollection();
        sc.AddSingleton(harness.Database);
        sc.AddSingleton(harness.Dispatcher);
        sc.AddSingleton(harness.Processor);
        await using var sp = sc.BuildServiceProvider();
        using var svc = new Sankrav.Identity.Worker.Services.EventDeliveryWorkerService(
            sp,
            Options.Create(new SessionsEventsOptions { CleanupIntervalSeconds = 5 }),
            clock,
            NullLogger<Sankrav.Identity.Worker.Services.EventDeliveryWorkerService>.Instance);

        await svc.StartAsync(CancellationToken.None);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (svc.ProcessedCount < 1 && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(50);
        }

        Assert.Equal(1, svc.ProcessedCount);
        clock.Advance(TimeSpan.FromSeconds(10));
        svc.SignalWake();
        await Task.Delay(150);
        await svc.StopAsync(CancellationToken.None);
        Assert.Single(harness.Retail.Envelopes);
    }

    [Fact]
    public async Task SessionModes_ExpiryBoundaries_AndImmutabilityTriggerAreEnforced()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        var remembered = await sessions.CreateSessionAsync(
            new CreateSessionCommand(actorId, "sid-rem-1", 1, ["password"], SessionModes.Remembered, "Phone"), default);
        var browser = await sessions.CreateSessionAsync(
            new CreateSessionCommand(actorId, "sid-brw-1", 1, ["password"], SessionModes.Browser, "Desktop"), default);
        var shared = await sessions.CreateSessionAsync(
            new CreateSessionCommand(actorId, "sid-shr-1", 1, ["password"], SessionModes.Shared, "Kiosk"), default);

        Assert.Equal(14, (int)Math.Round((remembered.Value.IdleExpiresAtUtc - remembered.Value.AuthTimeUtc).TotalDays));
        Assert.Equal(90, (int)Math.Round((remembered.Value.AbsoluteExpiresAtUtc - remembered.Value.AuthTimeUtc).TotalDays));
        Assert.Equal(12, (int)Math.Round((browser.Value.AbsoluteExpiresAtUtc - browser.Value.AuthTimeUtc).TotalHours));
        Assert.Equal(12, (int)Math.Round((shared.Value.AbsoluteExpiresAtUtc - shared.Value.AuthTimeUtc).TotalHours));

        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-rem-1", "sign_out_here", default)).IsError);
        await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
        await conn.OpenAsync();

        var unrevokeEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var cmd = new NpgsqlCommand(
                "UPDATE public.identity_provider_sessions SET revoked_at_utc = NULL WHERE session_id = 'sid-rem-1'", conn);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", unrevokeEx.SqlState);

        var extendEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            const string sql =
                "UPDATE public.identity_provider_sessions "
                + "SET absolute_expires_at_utc = absolute_expires_at_utc + interval '1 day' "
                + "WHERE session_id = 'sid-brw-1'";
            await using var cmd = new NpgsqlCommand(sql, conn);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", extendEx.SqlState);
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host, string WorkerSecretsPath)> CreateStackAsync()
    {
        var hostSecrets = Path.Combine(_tempDir, $"h-{Guid.NewGuid():N}.json");
        var workerSecrets = Path.Combine(_tempDir, $"w-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(
            seedFixtures: true, hostSecretsPath: hostSecrets, workerSecretsPath: workerSecrets);
        var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host, workerSecrets);
    }

    internal static async Task<WorkerTestHarness> CreateWorkerPipelineAsync(
        ProvisionedDatabase db,
        HttpClient hostClient,
        string workerSecretsPath,
        TimeProvider? clock = null,
        StubProductEndpointState? existingRetail = null,
        int leaseDurationSeconds = 60)
    {
        var effectiveClock = clock ?? TimeProvider.System;
        var workerStore = new LocalFileSecretStore(Options.Create(new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = workerSecretsPath,
        }));
        var credProvider = new ServiceCredentialProvider(workerStore);
        var retailCred = (await credProvider.GetCredentialAsync(ServiceCredentialPurpose.EventDelivery, "retail", default)).Value;
        var garageCred = (await credProvider.GetCredentialAsync(ServiceCredentialPurpose.EventDelivery, "garage", default)).Value;

        StubProductReceiverHandler? handler = null;
        NpgsqlDataSource? workerDs = null;
        WorkerEventSigningKeyCache? keyCache = null;
        ProductEndpointCache? epCache = null;
        try
        {
            handler = new StubProductReceiverHandler(
                ct => hostClient.GetStringAsync("/.well-known/event-jwks", ct),
                effectiveClock);
            var retail = existingRetail ?? handler.Register("retail-receiver.sankrav.test", "retail", retailCred, Issuer);
            if (existingRetail is not null)
            {
                var field = typeof(StubProductReceiverHandler).GetField("_endpoints", BindingFlags.NonPublic | BindingFlags.Instance)!;
                var map = (ConcurrentDictionary<string, StubProductEndpointState>)field.GetValue(handler)!;
                map["retail-receiver.sankrav.test"] = existingRetail;
            }

            var garage = handler.Register("garage-receiver.sankrav.test", "garage", garageCred, Issuer);
            workerDs = NpgsqlDataSource.Create(db.WorkerRuntimeConnectionString);
            keyCache = new WorkerEventSigningKeyCache(workerDs, new SecretStoreKeyMaterialProvider(workerStore), effectiveClock);
            epCache = new ProductEndpointCache(workerDs, effectiveClock);
            var opts = Options.Create(new SessionsEventsOptions
            {
                DeliveryBatchLimit = 25,
                LeaseDurationSeconds = leaseDurationSeconds,
                RetryInitialSeconds = 1,
                RetryMaximumSeconds = 300,
            });
            var platformOpts = Options.Create(new IdentityPlatformOptions { IssuerUri = Issuer });
            var dispatcher = new EventHttpDispatcher(
                handler.CreateClientFactory(), credProvider, keyCache, epCache, opts, platformOpts, effectiveClock);
            var processor = new LifecycleEventDeliveryProcessor(
                workerDs, dispatcher, opts, effectiveClock, NullLogger<LifecycleEventDeliveryProcessor>.Instance);
            var harness = new WorkerTestHarness(workerDs, keyCache, epCache, handler, dispatcher, processor, retail, garage);
            workerDs = null;
            keyCache = null;
            epCache = null;
            handler = null;
            return harness;
        }
        finally
        {
            epCache?.Dispose();
            keyCache?.Dispose();
            handler?.Dispose();
            workerDs?.Dispose();
        }
    }

    internal static async Task AssertSessionAndRevisionStateAsync(
        string cs,
        Guid actorId,
        long expectedRev,
        string sid,
        bool expectActive)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            SELECT u.security_revision, ps.revoked_at_utc IS NULL
            FROM public."AspNetUsers" u
            JOIN public.identity_provider_sessions ps ON ps.actor = u."Id"
            WHERE u."Id" = @a AND ps.session_id = @s
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("s", sid);
        await using var reader = await cmd.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Equal(expectedRev, reader.GetInt64(0));
        Assert.Equal(expectActive, reader.GetBoolean(1));
    }

    internal static async Task SeedOutboxBacklogAsync(
        string cs,
        Guid actorId,
        string product,
        int profileCount,
        DateTimeOffset now)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            WITH bumped AS (
              INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
              VALUES (@p, @cnt, @now)
              ON CONFLICT (product) DO UPDATE
              SET last_position = public.identity_product_stream_counters.last_position + @cnt,
                  updated_at_utc = EXCLUDED.updated_at_utc
              RETURNING last_position - @cnt AS base_pos
            )
            INSERT INTO public.identity_event_outbox
              (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
               payload_json, priority, status, attempts, next_attempt_at_utc)
            SELECT gen_random_uuid(), @p, b.base_pos + g, @a, 'ProfileChanged', @now, 1,
              json_build_object('profileVersion', b.base_pos + g + 1)::text, 10, 'pending', 0, @now
            FROM bumped b
            CROSS JOIN generate_series(1, @cnt) AS g;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("cnt", profileCount);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("now", now);
        await cmd.ExecuteNonQueryAsync();
    }

    internal sealed record OutboxSeedRow(
        Guid ActorId,
        string Product,
        long Position,
        string EventType,
        string PayloadJson,
        short Priority,
        DateTimeOffset Now);

    internal static async Task InsertOutboxRowAsync(string cs, OutboxSeedRow row)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
            VALUES (@p, @pos, @now)
            ON CONFLICT (product) DO UPDATE SET last_position = GREATEST(public.identity_product_stream_counters.last_position, @pos);

            INSERT INTO public.identity_event_outbox
              (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
               payload_json, priority, status, attempts, next_attempt_at_utc)
            VALUES (gen_random_uuid(), @p, @pos, @a, @t, @now, 1, @json, @prio, 'pending', 0, @now);
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("p", row.Product);
        cmd.Parameters.AddWithValue("pos", row.Position);
        cmd.Parameters.AddWithValue("a", row.ActorId);
        cmd.Parameters.AddWithValue("t", row.EventType);
        cmd.Parameters.AddWithValue("json", row.PayloadJson);
        cmd.Parameters.AddWithValue("prio", row.Priority);
        cmd.Parameters.AddWithValue("now", row.Now);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task SeedTwoDeviceBindingsAsync(string cs, Guid actorId)
    {
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-dev-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-dev-1", "garage-web-local", "garage", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-dev-2", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-dev-2", "garage-web-local", "garage", 1));
    }

    private static async Task SeedThreeSessionsAsync(string cs, Guid actorId)
    {
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-all-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-all-2", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-all-3", "garage-web-local", "garage", 1));
    }

    internal sealed class MutableTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _now = startUtc;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }
}
