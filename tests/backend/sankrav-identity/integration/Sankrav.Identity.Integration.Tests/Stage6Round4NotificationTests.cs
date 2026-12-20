using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round4NotificationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // High #1 (Part A): Every Stage 6 DB operation actually fires pg_notify on its expected PostgreSQL channel.
    [Fact]
    public async Task AllStage6Operations_EmitRealPostgresNotificationsOnExpectedChannels()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.notify@sankrav.test", "Notify User");
        var phoneContactId = await SeedVerifiedPhoneAsync(db.DeployerConnectionString, actorId, "+919999000044");
        await SeedProductLinkAsync(db.DeployerConnectionString, actorId, "retail");

        await using var listener = await PostgresChannelListener.StartAsync(db.DeployerConnectionString);

        await VerifySessionAndProfileNotificationsAsync(db.DeployerConnectionString, host, listener, actorId);
        await VerifyLifecycleAndAdminNotificationsAsync(host, listener, actorId, phoneContactId);
        await VerifyEventKeyNotificationsAsync(host, listener);
    }

    // High #1 (Part B): Live worker with 60s poll & 60s recheck reacts immediately via LISTEN/NOTIFY
    // for sign-out delivery, client logout pause, client logout resume, and signing key denial.
    [Fact]
    public async Task IdleWorkerWithLongPollIntervals_ReactsImmediatelyToSignOutPauseResumeAndKeyDenial()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-n1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-n2", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-n3", "retail-web-local", "retail", 1));

        await using var harness = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        await using var sp = BuildWorkerServices(harness);
        using var svc = new EventDeliveryWorkerService(
            sp,
            Options.Create(new SessionsEventsOptions
            {
                FallbackPollSeconds = 60,
                CleanupIntervalSeconds = 600,
                PausedLogoutRecheckSeconds = 60,
            }),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);

        await svc.StartAsync(CancellationToken.None);
        await Task.Delay(300);

        await AssertImmediateSignOutWakeAsync(db.DeployerConnectionString, host, harness, actorId);
        await AssertImmediatePauseAndResumeAsync(db.DeployerConnectionString, host, harness, actorId);
        await AssertImmediateKeyDenialAsync(db.DeployerConnectionString, host, harness, actorId);

        await svc.StopAsync(CancellationToken.None);
    }

    private static async Task VerifySessionAndProfileNotificationsAsync(
        string cs, IdentityHostFactory host, PostgresChannelListener listener, Guid actorId)
    {
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-ntf-1", "retail-web-local", "retail", 2));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-ntf-2", "retail-web-local", "retail", 2));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-ntf-2", "garage-web-local", "garage", 2));

        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        var backend = scope.ServiceProvider.GetRequiredService<IBackendSessionService>();
        var portal = scope.ServiceProvider.GetRequiredService<IPortalOperations>();
        var sweeper = scope.ServiceProvider.GetRequiredService<ISessionExpirySweeper>();

        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-ntf-1", "sign_out_here", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.False((await backend.TerminateAsync("retail", new Binding(actorId.ToString("D"), "sid-ntf-2"), default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.False((await sessions.SignOutEverywhereAsync(actorId, 2, default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.False((await portal.UpdateProfileAsync(
            new UpdateProfileCommand(actorId, "Notify Updated", "Notify", "User", "en"), default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        await SeedExpiredBoundSessionAsync(cs, actorId, "sid-ntf-exp");
        Assert.Equal(1, (await sweeper.ExpireDueSessionsAsync(default)).Value);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);
    }

    private static async Task VerifyLifecycleAndAdminNotificationsAsync(
        IdentityHostFactory host, PostgresChannelListener listener, Guid actorId, Guid phoneContactId)
    {
        using var scope = host.Services.CreateScope();
        var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
        var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();

        Assert.False((await lifecycle.RequestDeletionReviewAsync(actorId, "case-ntf-1", "ops:ntf", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.False((await lifecycle.WithdrawContactVerificationAsync(actorId, phoneContactId, "Reassigned", "ops:ntf", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.False((await lifecycle.DisableAccountAsync(actorId, "Fraud", "ops:ntf", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.False((await lifecycle.EnableAccountAsync(actorId, "Cleared", "ops:ntf", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.True((await lifecycle.CloseAccountAsync(actorId, "Closed", "ops:ntf", default)).IsError);

        await using var delivered = scope.ServiceProvider.GetRequiredService<NpgsqlDataSource>().CreateCommand("""
            UPDATE identity_event_outbox SET status='delivered',delivered_at_utc=now(),event_delivered_at_utc=now()
            WHERE product='retail' AND stream_position=1
            """);
        Assert.Equal(1, await delivered.ExecuteNonQueryAsync());
        Assert.False((await admin.ReplayAsync("retail", 1, 1, "ops:ntf", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.OutboxReadyChannel);

        Assert.False((await admin.SetDeliveryControlAsync(
            DeliveryControlScopes.ClientLogout, "retail-web-local", false, "ops:ntf", "Pause", default)).IsError);
        await listener.ExpectAsync("identity_client_registry_changed", "retail-web-local");

        Assert.False((await admin.SetDeliveryControlAsync(
            DeliveryControlScopes.ClientLogout, "retail-web-local", true, "ops:ntf", "Resume", default)).IsError);
        await listener.ExpectSetAsync(
            ("identity_client_registry_changed", "retail-web-local"),
            (EventOutboxSql.OutboxReadyChannel, "control_changed"));
    }

    private static async Task VerifyEventKeyNotificationsAsync(IdentityHostFactory host, PostgresChannelListener listener)
    {
        using var scope = host.Services.CreateScope();
        var keys = scope.ServiceProvider.GetRequiredService<IEventSigningKeyManager>();
        var existing = (await keys.ListKeysAsync(default)).Single(k => k.State == "Current").KeyId;

        var newKeyId = "ev-kid-notify-next";
        Assert.False((await keys.RegisterNextKeyAsync(newKeyId, BuildPublicJwk(newKeyId), "ops:ntf", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.EventKeyChangedChannel, newKeyId);

        Assert.False((await keys.PromoteNextKeyAsync(newKeyId, "ops:ntf", force: true, default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.EventKeyChangedChannel, newKeyId);

        Assert.False((await keys.RetirePreviousKeyAsync(existing, "ops:ntf", force: true, default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.EventKeyChangedChannel, existing);

        Assert.False((await keys.DenyKeyAsync(newKeyId, null, "ops:ntf", default)).IsError);
        await listener.ExpectAsync(EventOutboxSql.EventKeyChangedChannel, newKeyId);
    }

    private static async Task AssertImmediateSignOutWakeAsync(
        string cs, IdentityHostFactory host, WorkerTestHarness harness, Guid actorId)
    {
        var sw = Stopwatch.StartNew();
        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-n1", "sign_out_here", default)).IsError);
        }

        await WaitForStatusAsync(cs, "retail", 1, "delivered", TimeSpan.FromSeconds(2));
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Idle worker took {sw.Elapsed.TotalMilliseconds:F0}ms");
        Assert.Single(harness.Retail.Envelopes);
        Assert.Single(harness.Retail.Logouts);
    }

    private static async Task AssertImmediatePauseAndResumeAsync(
        string cs, IdentityHostFactory host, WorkerTestHarness harness, Guid actorId)
    {
        using (var scope = host.Services.CreateScope())
        {
            var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
            Assert.False((await admin.SetDeliveryControlAsync(
                DeliveryControlScopes.ClientLogout, "retail-web-local", false, "ops:n", "Pause", default)).IsError);
        }

        // Allow LISTEN notification to invalidate the warm 30s endpoint cache, then sign out.
        await Task.Delay(200);
        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-n2", "sign_out_here", default)).IsError);
        }

        await WaitForStatusAsync(cs, "retail", 2, "logout_paused", TimeSpan.FromSeconds(2));
        Assert.Equal(2, harness.Retail.Envelopes.Count);
        Assert.Single(harness.Retail.Logouts);

        // Resume -> MUST deliver immediately even though FallbackPollSeconds = 60 and PausedLogoutRecheckSeconds = 60!
        var sw = Stopwatch.StartNew();
        using (var scope = host.Services.CreateScope())
        {
            var admin = scope.ServiceProvider.GetRequiredService<IEventOutboxAdminService>();
            Assert.False((await admin.SetDeliveryControlAsync(
                DeliveryControlScopes.ClientLogout, "retail-web-local", true, "ops:n", "Resume", default)).IsError);
        }

        await WaitForStatusAsync(cs, "retail", 2, "delivered", TimeSpan.FromSeconds(2));
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Resume took {sw.Elapsed.TotalMilliseconds:F0}ms");
        Assert.Equal(2, harness.Retail.Logouts.Count);
    }

    private static async Task AssertImmediateKeyDenialAsync(
        string cs, IdentityHostFactory host, WorkerTestHarness harness, Guid actorId)
    {
        using (var scope = host.Services.CreateScope())
        {
            var keys = scope.ServiceProvider.GetRequiredService<IEventSigningKeyManager>();
            var activeKid = (await keys.ListKeysAsync(default)).Single(k => k.State == "Current").KeyId;
            Assert.False((await keys.DenyKeyAsync(activeKid, null, "ops:n", default)).IsError);
        }

        // Allow LISTEN notification to invalidate the warm 30s signing key cache, then sign out.
        await Task.Delay(200);
        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-n3", "sign_out_here", default)).IsError);
        }

        await WaitForErrorAsync(cs, "retail", 3, "signing_key_unavailable", TimeSpan.FromSeconds(2));
        Assert.Equal(2, harness.Retail.Envelopes.Count);
        Assert.Equal(2, harness.Retail.Logouts.Count);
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

    private static ServiceProvider BuildWorkerServices(WorkerTestHarness harness) =>
        new ServiceCollection()
            .AddSingleton(harness.Database)
            .AddSingleton(harness.Dispatcher)
            .AddSingleton(harness.Processor)
            .BuildServiceProvider();

    private static string BuildPublicJwk(string kid)
    {
        using var rsa = RSA.Create(2048);
        var pub = rsa.ExportParameters(includePrivateParameters: false);
        return JsonSerializer.Serialize(new
        {
            kty = "RSA",
            use = "sig",
            alg = "RS256",
            kid,
            n = Convert.ToBase64String(pub.Modulus!).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            e = Convert.ToBase64String(pub.Exponent!).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
        });
    }

    private static async Task<Guid> SeedVerifiedPhoneAsync(string cs, Guid actorId, string phone)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        var id = Guid.NewGuid();
        const string sql = """
            INSERT INTO public.account_contact
              (id, actor, kind, purpose, original, normalized, state, verified_at, notice, revision)
            VALUES (@id, @a, 'phone', 'login', @p, @p, 'verified', now(), '\x01'::bytea, 1)
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("p", phone);
        await cmd.ExecuteNonQueryAsync();
        return id;
    }

    private static async Task SeedProductLinkAsync(string cs, Guid actorId, string product)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_product_links (product, actor, state, linked_at_utc, protected_history, updated_at_utc)
            VALUES (@p, @a, 'active', now(), false, now())
            ON CONFLICT (product, actor) DO NOTHING
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("a", actorId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task SeedExpiredBoundSessionAsync(string cs, Guid actorId, string sid)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            VALUES (@sid, @a, now() - interval '2 days', ARRAY['password']::text[], 'remembered', 'Exp',
                    now() - interval '2 days', now() - interval '2 days', now() - interval '1 hour', now() + interval '1 day', 3);
            INSERT INTO public.identity_session_client_bindings
              (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
               logout_delivery_needed, created_at_utc, last_issued_at_utc)
            VALUES (@sid, 'retail-web-local', 'retail', @a, now() - interval '2 days', 'password', 3, true, now(), now());
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("sid", sid);
        cmd.Parameters.AddWithValue("a", actorId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task WaitForStatusAsync(string cs, string product, long pos, string expected, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow.Add(timeout);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (string.Equals(await ReadColumnAsync(cs, "status", product, pos), expected, StringComparison.Ordinal))
            {
                return;
            }

            await Task.Delay(30);
        }

        Assert.Equal(expected, await ReadColumnAsync(cs, "status", product, pos));
    }

    private static async Task WaitForErrorAsync(string cs, string product, long pos, string expected, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow.Add(timeout);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (string.Equals(await ReadColumnAsync(cs, "last_error_code", product, pos), expected, StringComparison.Ordinal))
            {
                return;
            }

            await Task.Delay(30);
        }

        Assert.Equal(expected, await ReadColumnAsync(cs, "last_error_code", product, pos));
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

    private sealed class PostgresChannelListener : IAsyncDisposable
    {
        private readonly NpgsqlConnection _conn;
        private readonly CancellationTokenSource _cts = new();
        private readonly Channel<(string Channel, string Payload)> _queue =
            Channel.CreateUnbounded<(string, string)>();
        private readonly Task _pump;

        private PostgresChannelListener(NpgsqlConnection conn)
        {
            _conn = conn;
            _conn.Notification += (_, args) => _queue.Writer.TryWrite((args.Channel, args.Payload));
            _pump = PumpAsync();
        }

        public static async Task<PostgresChannelListener> StartAsync(string connectionString)
        {
            var conn = new NpgsqlConnection(connectionString);
            await conn.OpenAsync();
            const string sql =
                "LISTEN identity_event_outbox_ready; "
                + "LISTEN identity_client_registry_changed; "
                + "LISTEN identity_event_key_registry_changed;";
            await using (var cmd = new NpgsqlCommand(sql, conn))
            {
                await cmd.ExecuteNonQueryAsync();
            }

            return new PostgresChannelListener(conn);
        }

        public async Task ExpectAsync(string expectedChannel, string? expectedPayload = null)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var (ch, payload) = await _queue.Reader.ReadAsync(timeout.Token);
            Assert.Equal(expectedChannel, ch);
            if (expectedPayload is not null)
            {
                Assert.Equal(expectedPayload, payload);
            }
        }

        public async Task ExpectSetAsync(params (string Channel, string Payload)[] expected)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var received = new HashSet<(string, string)>();
            for (var i = 0; i < expected.Length; i++)
            {
                received.Add(await _queue.Reader.ReadAsync(timeout.Token));
            }

            foreach (var item in expected)
            {
                Assert.Contains(item, received);
            }
        }

        private async Task PumpAsync()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    await _conn.WaitAsync(_cts.Token);
                }
            }
            catch (OperationCanceledException)
            {
                // Disposed.
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            try
            {
                await _pump;
            }
            catch (OperationCanceledException)
            {
                // Disposed.
            }

            _cts.Dispose();
            await _conn.DisposeAsync();
        }
    }
}
