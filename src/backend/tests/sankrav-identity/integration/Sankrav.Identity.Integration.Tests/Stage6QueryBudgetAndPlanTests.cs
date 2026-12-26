using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Portal;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6QueryBudgetAndPlanTests(SharedPostgresFixture fixture) : IDisposable
{
    private static readonly string[] VolSidArray = ["vol-s6-sid-1"];
    private static readonly string[] DeliveredStatusArray = ["delivered"];
    private static readonly string?[] NullErrorArray = [null];
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    private static readonly HashSet<string> GrowingTables =
    [
        with(StringComparer.OrdinalIgnoreCase),
        "AspNetUsers",
        "identity_provider_sessions",
        "identity_session_client_bindings",
        "identity_product_links",
        "identity_signal_receipts",
        "identity_event_outbox",
        "identity_session_tombstones",
    ];

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task Stage6HotPaths_MeetEveryQueryBudgetAcrossBatchSizesSessionCountsAndProducts()
    {
        var hostSecrets = Path.Combine(_tempDir, $"qb-h-{Guid.NewGuid():N}.json");
        var workerSecrets = Path.Combine(_tempDir, $"qb-w-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(
            seedFixtures: true, hostSecretsPath: hostSecrets, workerSecretsPath: workerSecrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        using var http = host.CreateClient();

        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var retailSignalKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "retail", default)).Value;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var sub = actorId.ToString("D");

        // Warm caches once before counting.
        _ = await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(
            http, "/api/v1/status",
            JsonSerializer.Serialize(new StatusRequest([new Binding(sub, "warm")]), ContractJson.Default.StatusRequest),
            retailStatusKey);

        using var monitor = new CommandMonitor();
        foreach (var size in new[] { 1, 50, Profile.StatusLimit })
        {
            var req = new StatusRequest(Enumerable.Range(0, size).Select(i => new Binding(sub, $"sid-b-{i}")).ToArray());
            _ = monitor.Take();
            var resp = await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(
                http, "/api/v1/status", JsonSerializer.Serialize(req, ContractJson.Default.StatusRequest), retailStatusKey);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            QueryBudgets.AssertWithinBudget($"Stage6StatusBatch_{size}", monitor.Take(), QueryBudgets.Stage6StatusQuery);
        }

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-qb-link", "retail-web-local", "retail", 1));
        foreach (var sig in new[]
        {
            new Signal("qb-link", sub, SignalTypes.LinkEstablished),
            new Signal("qb-prot", sub, SignalTypes.ProtectedBusinessHistoryEstablished),
            new Signal("qb-prot", sub, SignalTypes.ProtectedBusinessHistoryEstablished),
        })
        {
            _ = monitor.Take();
            var resp = await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(
                http, "/api/v1/signals", JsonSerializer.Serialize(sig, ContractJson.Default.Signal), retailSignalKey);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            QueryBudgets.AssertWithinBudget($"Stage6Signal_{sig.Type}", monitor.Take(), QueryBudgets.Stage6Signal);
        }

        await AssertSignOutCommandBudgetsAsync(db, host, actorId, monitor);
        await AssertSnapshotWorkerAndReplayBudgetsAsync(
            new BudgetRunContext(db, host, http, workerSecrets, retailStatusKey, actorId), monitor);
    }

    [Fact]
    public async Task Stage6Queries_ArchiveExecutionPlansWithZeroSequentialScansAndUsePartialClaimIndex()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        var now = DateTimeOffset.UtcNow;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await SignalBudgetTests.RegisterAsync(db.DeployerConnectionString);
        await SeedStage6VolumeAsync(db.DeployerConnectionString, actorId, now);
        await ExplainHostPlansAsync(db.HostRuntimeConnectionString, actorId, now);
        await ExplainWorkerPlansAsync(db.WorkerRuntimeConnectionString, now);
    }

    [Fact]
    public async Task PositionCounterContention_ConcurrentRevocationsProduceGapFreePositionsWithZeroDeadlocks()
    {
        var hostSecrets = Path.Combine(_tempDir, $"pm8-h-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: hostSecrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        const int concurrency = 24;
        for (var i = 0; i < concurrency; i++)
        {
            await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
                db.DeployerConnectionString, new(actorId, $"sid-conc-{i}", "retail-web-local", "retail", 1));
            await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
                db.DeployerConnectionString, new(actorId, $"sid-conc-{i}", "garage-web-local", "garage", 1));
        }

        var sw = Stopwatch.StartNew();
        var tasks = Enumerable.Range(0, concurrency).Select(async i =>
        {
            using var scope = host.Services.CreateScope();
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            var res = await sessions.SignOutSessionAsync(actorId, $"sid-conc-{i}", "sign_out_other_device", default);
            Assert.False(res.IsError);
        });
        await Task.WhenAll(tasks);
        sw.Stop();

        await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
        await conn.OpenAsync();
        foreach (var product in new[] { "retail", "garage" })
        {
            await using var cmd = new NpgsqlCommand(
                "SELECT count(*), min(stream_position), max(stream_position) FROM public.identity_event_outbox WHERE product=@p", conn);
            cmd.Parameters.AddWithValue("p", product);
            await using var reader = await cmd.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal((long)concurrency, reader.GetInt64(0));
            Assert.Equal(1L, reader.GetInt64(1));
            Assert.Equal((long)concurrency, reader.GetInt64(2));
        }

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10));
    }

    private sealed record BudgetRunContext(
        ProvisionedDatabase Db, IdentityHostFactory Host, HttpClient Http,
        string WorkerSecretsPath, string RetailStatusKey, Guid ActorId);

    private async Task ExplainHostPlansAsync(string hostCs, Guid actorId, DateTimeOffset now)
    {
        await using var hostConn = new NpgsqlConnection(hostCs);
        await hostConn.OpenAsync();
        await using var hostTx = await hostConn.BeginTransactionAsync();

        var statusPlan = await ExplainAsync(hostConn, hostTx, "stage6-status-batch", StatusQueryStore.BatchStatusSql, cmd =>
        {
            ServiceAdmission.Bind(cmd, null);
            cmd.Parameters.AddWithValue("product", "retail");
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.Add(new NpgsqlParameter("subs", NpgsqlDbType.Array | NpgsqlDbType.Uuid) { Value = new[] { actorId } });
            cmd.Parameters.Add(new NpgsqlParameter("sids", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = VolSidArray });
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(statusPlan, GrowingTables));
        Assert.Contains("ix_identity_session_client_bindings_product_sid", statusPlan, StringComparison.Ordinal);

        var snapPlan = await ExplainAsync(hostConn, hostTx, "stage6-snapshot-page", SnapshotStore.SnapshotPageSql, cmd =>
        {
            ServiceAdmission.Bind(cmd, null);
            cmd.Parameters.AddWithValue("product", "retail");
            cmd.Parameters.AddWithValue("after", 25_000L);
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("page_limit", 501);
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(snapPlan, GrowingTables));
        Assert.Contains("ux_identity_event_outbox_product_position", snapPlan, StringComparison.Ordinal);

        var expiryPlan = await ExplainAsync(
            hostConn, hostTx, "stage6-session-expiry-sweep", SessionExpirySweeper.ExpireDueSessionsSql, cmd =>
        {
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("retain_until", now.AddDays(37));
            cmd.Parameters.AddWithValue("batch_size", 100);
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(expiryPlan, GrowingTables));
        Assert.Contains("ix_identity_provider_sessions_active_expiry", expiryPlan, StringComparison.Ordinal);

        Assert.Contains("ix_provider_unrevoked_created", expiryPlan, StringComparison.Ordinal);
        await ExplainHostMutationPlansAsync(hostConn, hostTx, actorId, now);
        await hostTx.RollbackAsync();
    }

    private async Task ExplainHostMutationPlansAsync(
        NpgsqlConnection hostConn, NpgsqlTransaction hostTx, Guid actorId, DateTimeOffset now)
    {
        var signalPlan = await ExplainAsync(hostConn, hostTx, "stage6-signal-protect", SignalStore.ProcessSignalSql, cmd =>
        {
            ServiceAdmission.Bind(cmd, new ServiceAdmission { Digest = "test-signal-digest" });
            cmd.Parameters.AddWithValue("product", "retail");
            cmd.Parameters.AddWithValue("signal_id", "plan-sig-1");
            cmd.Parameters.AddWithValue("actor", actorId);
            cmd.Parameters.AddWithValue("signal_type", SignalTypes.ProtectedBusinessHistoryEstablished);
            cmd.Parameters.AddWithValue("case_id", NpgsqlDbType.Varchar, DBNull.Value);
            cmd.Parameters.AddWithValue("review_status", NpgsqlDbType.Varchar, DBNull.Value);
            cmd.Parameters.AddWithValue("review_revision", NpgsqlDbType.Bigint, DBNull.Value);
            cmd.Parameters.AddWithValue("final_attempt", false);
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("audit_accepted", "accepted:retail:plan");
            cmd.Parameters.AddWithValue("audit_conflict", "conflict:retail:plan");
            cmd.Parameters.AddWithValue("audit_denied", "denied:retail:plan");
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(signalPlan, GrowingTables));

        var termPlan = await ExplainAsync(hostConn, hostTx, "stage6-backend-terminate", BackendSessionStore.TerminateSql, cmd =>
        {
            cmd.Parameters.AddWithValue("origin_product", "retail");
            cmd.Parameters.AddWithValue("sid", "vol-s6-sid-1");
            cmd.Parameters.AddWithValue("actor", actorId);
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("retain_until", now.AddDays(37));
            cmd.Parameters.AddWithValue("audit_ok", "backend_terminate:retail");
            cmd.Parameters.AddWithValue("audit_denied", "backend_terminate_denied:retail");
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(termPlan, GrowingTables));

        var signOutHerePlan = await ExplainAsync(
            hostConn, hostTx, "stage6-signout-here", ProviderSessionStore.SignOutOneSessionSql, cmd =>
            {
                cmd.Parameters.AddWithValue("sid", "vol-s6-sid-2");
                cmd.Parameters.AddWithValue("actor", actorId);
                cmd.Parameters.AddWithValue("now", now);
                cmd.Parameters.AddWithValue("retain_until", now.AddDays(37));
                cmd.Parameters.AddWithValue("reason", "sign_out_here");
                cmd.Parameters.AddWithValue("origin_client", NpgsqlDbType.Varchar, DBNull.Value);
                cmd.Parameters.AddWithValue("origin_product", NpgsqlDbType.Varchar, DBNull.Value);
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(signOutHerePlan, GrowingTables));

        var replayPlan = await ExplainAsync(hostConn, hostTx, "stage6-replay", EventOutboxAdminStore.ReplaySql, cmd =>
        {
            cmd.Parameters.AddWithValue("product", "retail");
            cmd.Parameters.AddWithValue("from_position", 24_900L);
            cmd.Parameters.AddWithValue("to_position", 25_000L);
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("audit_outcome", "replay:retail:plan");
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(replayPlan, GrowingTables));
        Assert.Contains("ux_identity_event_outbox_product_position", replayPlan, StringComparison.Ordinal);
    }

    private async Task ExplainWorkerPlansAsync(string workerCs, DateTimeOffset now)
    {
        await using var workerConn = new NpgsqlConnection(workerCs);
        await workerConn.OpenAsync();
        await using var workerTx = await workerConn.BeginTransactionAsync();

        var claimPlan = await ExplainAsync(
            workerConn, workerTx, "stage6-worker-claim", LifecycleEventDeliveryProcessor.ClaimBatchSql, cmd =>
            {
                cmd.Parameters.AddWithValue("now", now);
                cmd.Parameters.AddWithValue("lease_id", Guid.NewGuid());
                cmd.Parameters.AddWithValue("lease_duration", TimeSpan.FromSeconds(60));
                cmd.Parameters.AddWithValue("batch_size", 100);
                var empty = Array.Empty<string>();
                cmd.Parameters.Add(new NpgsqlParameter("busy_products", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = empty });
                cmd.Parameters.Add(new NpgsqlParameter("busy_standard_products", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = empty });
                cmd.Parameters.Add(new NpgsqlParameter("busy_retry_products", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = empty });
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(claimPlan, GrowingTables));
        Assert.Contains("ix_identity_event_outbox_pending_claim", claimPlan, StringComparison.Ordinal);

        var recordPlan = await ExplainAsync(
            workerConn, workerTx, "stage6-worker-record-results", LifecycleEventDeliveryProcessor.RecordResultsSql, cmd =>
            {
                var p = cmd.Parameters;
                p.AddWithValue("lease_id", Guid.NewGuid());
                p.Add(new NpgsqlParameter("ids", NpgsqlDbType.Array | NpgsqlDbType.Uuid) { Value = new[] { Guid.NewGuid() } });
                p.Add(new NpgsqlParameter("statuses", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = DeliveredStatusArray });
                p.AddWithValue("now", now);
                p.Add(new NpgsqlParameter("retry_delays", NpgsqlDbType.Array | NpgsqlDbType.Interval) { Value = new[] { TimeSpan.Zero } });
                DateTimeOffset?[] deliv = [now];
                p.Add(new NpgsqlParameter("event_delivered_at", NpgsqlDbType.Array | NpgsqlDbType.TimestampTz) { Value = deliv });
                p.Add(new NpgsqlParameter("delivered_at", NpgsqlDbType.Array | NpgsqlDbType.TimestampTz) { Value = deliv });
                p.Add(new NpgsqlParameter("errors", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = NullErrorArray });
                p.Add(new NpgsqlParameter("logout_delivered_json", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = NullErrorArray });
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(recordPlan, GrowingTables));

        var cleanupPlan = await ExplainAsync(
            workerConn, workerTx, "stage6-cleanup-chunk", LifecycleEventDeliveryProcessor.CleanupSql, cmd =>
            {
                cmd.Parameters.AddWithValue("now", now);
                cmd.Parameters.AddWithValue("outbox_cutoff", now.AddDays(-7));
                cmd.Parameters.AddWithValue("chunk_size", 500);
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(cleanupPlan, GrowingTables));
        await workerTx.RollbackAsync();
    }

    private static async Task AssertSignOutCommandBudgetsAsync(
        ProvisionedDatabase db, IdentityHostFactory host, Guid actorId, CommandMonitor monitor)
    {
        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-qb-here", "retail-web-local", "retail", 1));
        _ = monitor.Take();
        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-qb-here", "sign_out_here", default)).IsError);
        QueryBudgets.AssertWithinBudget("Stage6SignOutHere", monitor.Take(), QueryBudgets.Stage6SignOutHere);

        long expectedRev = 1;
        foreach (var sessionCount in new[] { 1, 10, 100 })
        {
            await SeedManySessionsAsync(db.DeployerConnectionString, actorId, $"batch-{sessionCount}", sessionCount, expectedRev);
            _ = monitor.Take();
            var res = await sessions.SignOutEverywhereAsync(actorId, expectedRev, default);
            Assert.False(res.IsError);
            QueryBudgets.AssertWithinBudget(
                $"Stage6SignOutEverywhere_{sessionCount}", monitor.Take(), QueryBudgets.Stage6SignOutEverywhere);
            expectedRev = res.Value.NewSecurityRevision;
        }
    }

    private static async Task AssertSnapshotWorkerAndReplayBudgetsAsync(
        BudgetRunContext ctx,
        CommandMonitor monitor)
    {
        _ = monitor.Take();
        using (var snapReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/snapshot?after=0&limit=50"))
        {
            snapReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ctx.RetailStatusKey);
            Assert.Equal(HttpStatusCode.OK, (await ctx.Http.SendAsync(snapReq)).StatusCode);
        }

        QueryBudgets.AssertWithinBudget("Stage6SnapshotPage", monitor.Take(), QueryBudgets.Stage6SnapshotPage);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            ctx.Db, ctx.Http, ctx.WorkerSecretsPath);
        _ = await worker.Processor.ProcessBatchAsync(default);

        foreach (var count in new[] { 1, 10, 20 })
        {
            await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
                ctx.Db.DeployerConnectionString, ctx.ActorId, "retail", count, DateTimeOffset.UtcNow);
            await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
                ctx.Db.DeployerConnectionString, ctx.ActorId, "garage", count, DateTimeOffset.UtcNow);

            _ = monitor.Take();
            var processed = await worker.Processor.ProcessBatchAsync(default);
            Assert.True(processed > 0);
            QueryBudgets.AssertWithinBudget(
                $"Stage6WorkerCycle_{count}", monitor.Take(), QueryBudgets.Stage6WorkerDeliveryCycle);
        }

        using var scope = ctx.Host.Services.CreateScope();
        var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
        _ = monitor.Take();
        Assert.False((await admin.ReplayAsync("retail", 1, null, "ops:test", default)).IsError);
        QueryBudgets.AssertWithinBudget("Stage6Replay", monitor.Take(), QueryBudgets.Stage6Replay);

        _ = monitor.Take();
        _ = await worker.Processor.CleanupExpiredAsync(default);
        QueryBudgets.AssertWithinBudget("Stage6CleanupChunk", monitor.Take(), QueryBudgets.Stage6CleanupChunk);
    }

    private static async Task SeedManySessionsAsync(string cs, Guid actorId, string prefix, int count, long rev)
    {
        var now = DateTimeOffset.UtcNow;
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            SELECT @prefix || '-' || g, @a, @now, ARRAY['password']::text[], 'remembered', 'Dev ' || g,
              @now, @now, @now + interval '14 days', @now + interval '90 days', @rev
            FROM generate_series(1, @cnt) AS g
            ON CONFLICT (session_id) DO NOTHING;

            INSERT INTO public.identity_session_client_bindings
              (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
               logout_delivery_needed, created_at_utc, last_issued_at_utc)
            SELECT @prefix || '-' || g, c.cid, c.prod, @a, @now, 'password', @rev, true, @now, @now
            FROM generate_series(1, @cnt) AS g
            CROSS JOIN (VALUES ('retail-web-local', 'retail'), ('garage-web-local', 'garage')) AS c(cid, prod)
            ON CONFLICT (session_id, client_id) DO NOTHING;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("prefix", prefix);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("rev", rev);
        cmd.Parameters.AddWithValue("cnt", count);
        await cmd.ExecuteNonQueryAsync();
    }

    private const string VolumeSql = """
            INSERT INTO identity_session_lifetime_policy(max_age_hours,effective_at)
            VALUES (1,@now-interval '10 days'),(2160,@now-interval '5 days');
            INSERT INTO public."AspNetUsers"
              ("Id","UserName","NormalizedUserName","Email","NormalizedEmail","EmailConfirmed",
               "PhoneNumberConfirmed","TwoFactorEnabled","LockoutEnabled","AccessFailedCount",
               "SecurityStamp","ConcurrencyStamp","security_revision","display_name","created_at_utc","Status")
            SELECT ('60000000-0000-0000-0000-'||lpad(to_hex(g),12,'0'))::uuid,
              's6vol-'||g||'@sankrav.test','S6VOL-'||g||'@SANKRAV.TEST',
              's6vol-'||g||'@sankrav.test','S6VOL-'||g||'@SANKRAV.TEST',
              true,false,false,true,0,'S6-'||g,'C6-'||g,1,'Vol '||g,@now,'active'
            FROM generate_series(1, 2000) g ON CONFLICT DO NOTHING;
            INSERT INTO public.identity_product_links (product, actor, state, linked_at_utc, protected_history, updated_at_utc)
            SELECT 'retail', ('60000000-0000-0000-0000-'||lpad(to_hex(g),12,'0'))::uuid, 'active', @now, false, @now
            FROM generate_series(1, 2000) g ON CONFLICT (product, actor) DO NOTHING;
            INSERT INTO public.identity_product_links (product, actor, state, linked_at_utc, protected_history, updated_at_utc)
            VALUES ('retail', @a, 'active', @now, false, @now) ON CONFLICT (product, actor) DO NOTHING;
            INSERT INTO public.identity_signal_receipts (product, signal_id, actor, signal_type, received_at_utc)
            SELECT 'retail', 'vol-sig-' || g, ('60000000-0000-0000-0000-'||lpad(to_hex(g),12,'0'))::uuid, 'LinkEstablished', @now
            FROM generate_series(1, 2000) g ON CONFLICT (product, signal_id) DO NOTHING;
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            SELECT 'vol-s6-sid-' || g,
              CASE WHEN g <= 2 THEN @a ELSE ('60000000-0000-0000-0000-'||lpad(to_hex(g),12,'0'))::uuid END,
              @now, ARRAY['password']::text[], 'remembered', 'Vol ' || g,
              @now-interval '3 days', @now, @now + interval '14 days', @now + interval '90 days', 1
            FROM generate_series(1, 2000) AS g
            ON CONFLICT (session_id) DO NOTHING;
            INSERT INTO public.identity_session_client_bindings
              (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
               logout_delivery_needed, created_at_utc, last_issued_at_utc)
            SELECT 'vol-s6-sid-' || g, 'retail-web-local', 'retail',
              CASE WHEN g <= 2 THEN @a ELSE ('60000000-0000-0000-0000-'||lpad(to_hex(g),12,'0'))::uuid END,
              @now, 'password', 1, true, @now, @now
            FROM generate_series(1, 2000) AS g
            ON CONFLICT (session_id, client_id) DO NOTHING;
            INSERT INTO public.identity_event_outbox
              (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
               payload_json, priority, status, attempts, next_attempt_at_utc, delivered_at_utc)
            SELECT gen_random_uuid(), 'retail', g, @a, 'ProfileChanged', @now - interval '10 days', 1,
              '{"profileVersion":2}', 10,
              CASE WHEN g <= 29980 THEN 'delivered' ELSE 'pending' END,
              CASE WHEN g <= 29980 THEN 1 ELSE 0 END,
              @now,
              CASE WHEN g <= 29980 THEN @now - interval '10 days' ELSE NULL END
            FROM generate_series(1, 30000) AS g;
            INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
            VALUES ('retail', 30001, @now)
            ON CONFLICT (product) DO UPDATE SET last_position = 30001, updated_at_utc = @now;
            INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
            SELECT 'vol-tomb-' || g, @a, @now - interval '40 days', @now - interval '1 day'
            FROM generate_series(1, 2000) AS g ON CONFLICT (session_id) DO NOTHING;
            INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
            VALUES ('vol-s6-sid-1', @a, @now - interval '1 hour', @now + interval '36 days') ON CONFLICT (session_id) DO NOTHING;
            INSERT INTO public.identity_event_outbox
              (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
               payload_json, priority, status, attempts, next_attempt_at_utc, delivered_at_utc)
            VALUES (gen_random_uuid(), 'retail', 30001, @a, 'SecurityRevisionChanged', @now - interval '30 minutes', 1,
              '{"revision":2}', 1, 'delivered', 1, @now, @now - interval '30 minutes');

            ANALYZE public."AspNetUsers", public.identity_provider_sessions,
                    public.identity_session_client_bindings, public.identity_product_links,
                    public.identity_signal_receipts, public.identity_event_outbox,
                    public.identity_session_tombstones;
            """;

    private static async Task SeedStage6VolumeAsync(string cs, Guid actorId, DateTimeOffset now)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(VolumeSql, conn);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("now", now);
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<string> ExplainAsync(
        NpgsqlConnection conn, NpgsqlTransaction tx, string name, string sql, Action<NpgsqlCommand> bind)
    {
        await using var cmd = new NpgsqlCommand("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + sql, conn, tx);
        bind(cmd);
        var plan = (string)(await cmd.ExecuteScalarAsync())!;
        var plansDir = Path.Combine(fixture.RepoRoot, "docs", "evidence", "sessions-events-logout", "plans");
        Directory.CreateDirectory(plansDir);
        await File.WriteAllTextAsync(Path.Combine(plansDir, $"{name}.json"), plan);
        return plan;
    }
}
