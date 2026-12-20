using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using ErrorOr;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round2ConcurrencyTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // Medium #5 & #6: Expiry sweep has zero deadlocks racing SignOutEverywhere, drains a 230-session backlog
    // in one wake, and logs sweep failures rather than discarding them.
    [Fact]
    public async Task SessionExpirySweeper_NoDeadlocks_DrainsBacklog_AndLogsErrors()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        long rev = 1;
        for (var i = 0; i < 30; i++)
        {
            await SeedExpiredSessionsAsync(db.DeployerConnectionString, actorId, $"race-{i}", count: 3, rev);
            var sweepTask = Task.Run(async () =>
            {
                using var s = host.Services.CreateScope();
                return await s.ServiceProvider.GetRequiredService<ISessionExpirySweeper>().ExpireDueSessionsAsync(default);
            });
            var signOutTask = Task.Run(async () =>
            {
                using var s = host.Services.CreateScope();
                return await s.ServiceProvider.GetRequiredService<ISessionService>().SignOutEverywhereAsync(actorId, rev, default);
            });

            var sweepRes = await sweepTask;
            var signOutRes = await signOutTask;
            Assert.False(sweepRes.IsError, sweepRes.IsError ? sweepRes.FirstError.Description : string.Empty);
            Assert.False(signOutRes.IsError, signOutRes.IsError ? signOutRes.FirstError.Description : string.Empty);
            rev = signOutRes.Value.NewSecurityRevision;
        }

        // Seed 230 expired sessions (> 2 batches of 100) and drain all in a single wake.
        await SeedExpiredSessionsAsync(db.DeployerConnectionString, actorId, "backlog", count: 230, rev);
        using var sweeperSvc = new SessionExpirySweeperService(
            host.Services,
            Options.Create(new SessionsEventsOptions { SessionExpirySweepBatchSize = 100 }),
            NullLogger<SessionExpirySweeperService>.Instance);
        Assert.Equal(230, await sweeperSvc.DrainDueSessionsAsync(default));

        // Verify failure logging (not silently discarded).
        var logSink = new ListLogger<SessionExpirySweeperService>();
        await using var failingServices = new ServiceCollection()
            .AddScoped<ISessionExpirySweeper>(_ => new FailingSweeper())
            .BuildServiceProvider();
        using var failingSvc = new SessionExpirySweeperService(
            failingServices,
            Options.Create(new SessionsEventsOptions { SessionExpirySweepBatchSize = 100 }),
            logSink);
        Assert.Equal(0, await failingSvc.DrainDueSessionsAsync(default));
        Assert.Contains(logSink.Messages, m => m.Contains("sweep.boom", StringComparison.Ordinal));
    }

    // Medium #7: Rotating and swapping the cached event signing key mid-dispatch never disposes the RSA key
    // still held by an in-flight EventSigningLease; both event and logout succeed cleanly.
    [Fact]
    public async Task SigningKeySwapMidDispatch_InFlightLeaseCompletesEventAndLogoutCleanly()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-rot-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-rot-2", "retail-web-local", "retail", 1));

        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-rot-1", "sign_out_here", default)).IsError);
        }

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        var rotatedKid = "ekid-mid-flight-2026-02";
        var swapped = false;
        worker.Retail.OnBeforeEventResponseAsync = async () =>
        {
            if (swapped)
            {
                return;
            }

            swapped = true;
            await StageNewEventKeyAndPromoteAsync(host, workerSecrets, rotatedKid);
            Assert.Equal(rotatedKid, await worker.ForceReloadActiveKeyAsync(default));
        };

        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.True(swapped);
        Assert.Equal("delivered", await ReadOutboxStatusAtPosAsync(db.DeployerConnectionString, "retail", 1));
        Assert.Equal("ekid-local-2026-01", Assert.Single(worker.Retail.Envelopes).Kid);
        Assert.Equal("ekid-local-2026-01", Assert.Single(worker.Retail.Logouts).Kid);

        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-rot-2", "sign_out_here", default)).IsError);
        }

        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        Assert.Equal(rotatedKid, worker.Retail.Envelopes.Last().Kid);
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

    private static async Task StageNewEventKeyAndPromoteAsync(IdentityHostFactory host, string workerSecretsPath, string keyId)
    {
        using var rsa = RSA.Create(2048);
        var workerStore = new LocalFileSecretStore(Options.Create(new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = workerSecretsPath,
        }));
        await workerStore.SetSecretAsync($"identity--event-key--{keyId}", rsa.ExportRSAPrivateKeyPem(), default);
        var pub = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = JsonSerializer.Serialize(new
        {
            kty = "RSA",
            use = "sig",
            alg = "RS256",
            kid = keyId,
            n = Convert.ToBase64String(pub.Modulus!).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            e = Convert.ToBase64String(pub.Exponent!).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
        });
        using var scope = host.Services.CreateScope();
        var mgr = scope.ServiceProvider.GetRequiredService<IEventSigningKeyManager>();
        Assert.False((await mgr.RegisterNextKeyAsync(keyId, jwk, "ops:rot", default)).IsError);
        Assert.False((await mgr.PromoteNextKeyAsync(keyId, "ops:rot", force: true, default)).IsError);
        host.Services.GetRequiredService<EventJwksCache>().Invalidate();
    }

    private static async Task SeedExpiredSessionsAsync(string cs, Guid actorId, string prefix, int count, long rev)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            SELECT @prefix || '-' || g, @a, now() - interval '2 days', ARRAY['password']::text[], 'remembered', 'Old',
                   now() - interval '2 days', now() - interval '2 days',
                   now() - interval '1 hour', now() + interval '1 day', @rev
            FROM generate_series(1, @cnt) AS g;

            INSERT INTO public.identity_session_client_bindings
              (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
               logout_delivery_needed, created_at_utc, last_issued_at_utc)
            SELECT @prefix || '-' || g, 'retail-web-local', 'retail', @a, now() - interval '2 days', 'password', @rev,
                   true, now() - interval '2 days', now() - interval '2 days'
            FROM generate_series(1, @cnt) AS g;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("prefix", prefix);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("rev", rev);
        cmd.Parameters.AddWithValue("cnt", count);
        await cmd.ExecuteNonQueryAsync();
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

    private sealed class FailingSweeper : ISessionExpirySweeper
    {
        public Task<ErrorOr<int>> ExpireDueSessionsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<ErrorOr<int>>(Error.Failure("sweep.boom", "Simulated sweep failure"));
    }

    private sealed class ListLogger<T> : ILogger<T>
    {
        public ConcurrentQueue<string> Messages { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Enqueue(formatter(state, exception));
    }
}
