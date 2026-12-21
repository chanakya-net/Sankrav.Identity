using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round4SnapshotSweeperWithdrawalTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // Medium #2: 8 parallel snapshot requests racing on 400 tombstones needing repair MUST ALL return all 400 revocations.
    [Fact]
    public async Task ParallelSnapshotRequestsWith400MissingTombstones_AllReturnEveryRevocation()
    {
        var (db, host) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await SeedOrphanTombstonesAsync(db.DeployerConnectionString, actorId, "retail", 400);

        string apiKey;
        using (var scope = host.Services.CreateScope())
        {
            var creds = scope.ServiceProvider.GetRequiredService<IServiceCredentialProvider>();
            apiKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        }

        using var startGate = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            startGate.Wait();
            using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/snapshot?after=0&limit=500");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
            using var res = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            return JsonSerializer.Deserialize(await res.Content.ReadAsStringAsync(), ContractJson.Default.Snapshot)!;
        })).ToArray();

        startGate.Set();
        var snapshots = await Task.WhenAll(tasks);

        foreach (var snap in snapshots)
        {
            Assert.Equal(400, snap.Items.Length);
            Assert.Equal(400, snap.Items.Select(i => i.Position).Distinct().Count());
            Assert.Equal(400, snap.Items.Select(i => i.RevokedSid).Distinct(StringComparer.Ordinal).Count());
        }

        Assert.Equal(400, await CountOutboxRowsAsync(db.DeployerConnectionString, "retail"));
    }

    // Low #1: A locked user holding the 120 oldest expired sessions must NOT stall the expiry sweep from clearing 250 unlocked sessions.
    [Fact]
    public async Task ExpirySweep_SkipsLockedUserHolding120OldestSessions_AndClearsAll250UnlockedSessions()
    {
        var (db, host) = await CreateStackAsync();
        await using var hostLease = host;
        var lockedUser = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var unlockedUser = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.sweep120@sankrav.test", "Sweep Unlocked");

        await SeedExpiredSessionsAsync(db.DeployerConnectionString, lockedUser, "lk120", 120, 1, TimeSpan.FromHours(6));
        await SeedExpiredSessionsAsync(db.DeployerConnectionString, unlockedUser, "un250", 250, 2, TimeSpan.FromHours(1));

        await using var lockConn = new NpgsqlConnection(db.DeployerConnectionString);
        await lockConn.OpenAsync();
        await using var lockTx = await lockConn.BeginTransactionAsync();
        const string lockSql = "SELECT 1 FROM public.\"AspNetUsers\" WHERE \"Id\"=@a FOR UPDATE";
        await using (var lockCmd = new NpgsqlCommand(lockSql, lockConn, lockTx))
        {
            lockCmd.Parameters.AddWithValue("a", lockedUser);
            _ = await lockCmd.ExecuteScalarAsync();
        }

        using var sweeper = new SessionExpirySweeperService(
            host.Services,
            Options.Create(new SessionsEventsOptions { SessionExpirySweepBatchSize = 100 }),
            NullLogger<SessionExpirySweeperService>.Instance);
        Assert.Equal(250, await sweeper.DrainDueSessionsAsync(default));
        Assert.Equal(0, await CountActiveSessionsAsync(db.DeployerConnectionString, unlockedUser));
        Assert.Equal(120, await CountActiveSessionsAsync(db.DeployerConnectionString, lockedUser));
        await lockTx.RollbackAsync();
    }

    // Low #2: Withdrawing a contact's verification MUST NOT queue a security notice to that withdrawn contact.
    [Fact]
    public async Task WithdrawContactVerification_DoesNotQueueSecurityNoticeToWithdrawnContact()
    {
        var (db, host) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.wdnotice@sankrav.test", "WD Notice User");
        var emailContactId = await GetContactIdByKindAsync(db.DeployerConnectionString, actorId, "email");
        var phoneContactId = await SeedVerifiedPhoneAsync(db.DeployerConnectionString, actorId, "+919999000088");

        // 1. Withdraw phone (e.g. reassigned to a stranger): ZERO SMS notices queued; remaining verified email gets notice.
        await ClearDeliveriesAsync(db.DeployerConnectionString, actorId);
        using (var scope = host.Services.CreateScope())
        {
            var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
            Assert.False((await lifecycle.WithdrawContactVerificationAsync(
                actorId, phoneContactId, "Reassigned", "ops:wd", default)).IsError);
        }

        var (smsAfterPhoneWd, emailAfterPhoneWd) = await CountNoticesAsync(db.DeployerConnectionString, actorId);
        Assert.Equal(0, smsAfterPhoneWd);
        Assert.Equal(1, emailAfterPhoneWd);

        // 2. Disable account and withdraw the last remaining verified email: ZERO notices queued to that withdrawn email.
        using (var scope = host.Services.CreateScope())
        {
            var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
            Assert.False((await lifecycle.DisableAccountAsync(actorId, "Compromise", "ops:wd", default)).IsError);
        }

        await ClearDeliveriesAsync(db.DeployerConnectionString, actorId);
        using (var scope = host.Services.CreateScope())
        {
            var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
            Assert.False((await lifecycle.WithdrawContactVerificationAsync(
                actorId, emailContactId, "Bounced", "ops:wd", default)).IsError);
        }

        var (smsAfterEmailWd, emailAfterEmailWd) = await CountNoticesAsync(db.DeployerConnectionString, actorId);
        Assert.Equal(0, smsAfterEmailWd);
        Assert.Equal(0, emailAfterEmailWd);
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host)> CreateStackAsync()
    {
        var hostSecrets = Path.Combine(_tempDir, $"h-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: hostSecrets);
        var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host);
    }

    private static async Task SeedOrphanTombstonesAsync(string cs, Guid actorId, string product, int count)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision, revoked_at_utc, revocation_reason)
            SELECT 'orph-' || g, @a, now() - interval '2 hours', ARRAY['password']::text[], 'remembered', 'Dev',
                   now() - interval '2 hours', now() - interval '2 hours', now() + interval '1 day', now() + interval '10 days',
                   1, now() - interval '1 hour' + (g * interval '1 millisecond'), 'sign_out_here'
            FROM generate_series(1, @cnt) AS g;

            INSERT INTO public.identity_session_client_bindings
              (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
               logout_delivery_needed, created_at_utc, last_issued_at_utc, revoked_at_utc)
            SELECT 'orph-' || g, 'retail-web-local', @p, @a, now() - interval '2 hours', 'password', 1,
                   true, now() - interval '2 hours', now() - interval '2 hours', now() - interval '1 hour'
            FROM generate_series(1, @cnt) AS g;

            INSERT INTO public.identity_session_tombstones (session_id, actor, revoked_at_utc, retain_until_utc)
            SELECT 'orph-' || g, @a, now() - interval '1 hour' + (g * interval '1 millisecond'), now() + interval '30 days'
            FROM generate_series(1, @cnt) AS g;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("cnt", count);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task SeedExpiredSessionsAsync(
        string cs, Guid actorId, string prefix, int count, long rev, TimeSpan expiredAgo)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            SELECT @prefix || '-' || g, @a, now() - interval '2 days', ARRAY['password']::text[], 'remembered', 'Old',
                   now() - interval '2 days', now() - interval '2 days',
                   @exp + (g * interval '1 millisecond'), now() + interval '1 day', @rev
            FROM generate_series(1, @cnt) AS g;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("prefix", prefix);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("exp", DateTimeOffset.UtcNow - expiredAgo);
        cmd.Parameters.AddWithValue("rev", rev);
        cmd.Parameters.AddWithValue("cnt", count);
        await cmd.ExecuteNonQueryAsync();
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

    private static async Task<Guid> GetContactIdByKindAsync(string cs, Guid actorId, string kind)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT id FROM public.account_contact WHERE actor=@a AND kind=@k AND state='verified' LIMIT 1", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        cmd.Parameters.AddWithValue("k", kind);
        return (Guid)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task ClearDeliveriesAsync(string cs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("DELETE FROM public.account_delivery WHERE actor=@a", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<(int Sms, int Email)> CountNoticesAsync(string cs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        const string sql = """
            SELECT
              count(*) FILTER (WHERE sms)::int,
              count(*) FILTER (WHERE NOT sms)::int
            FROM public.account_delivery
            WHERE actor = @a AND challenge IS NULL
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("a", actorId);
        await using var reader = await cmd.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        return (reader.GetInt32(0), reader.GetInt32(1));
    }

    private static async Task<int> CountOutboxRowsAsync(string cs, string product)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT count(*) FROM public.identity_event_outbox WHERE product=@p", conn);
        cmd.Parameters.AddWithValue("p", product);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }

    private static async Task<int> CountActiveSessionsAsync(string cs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT count(*) FROM public.identity_provider_sessions WHERE actor=@a AND revoked_at_utc IS NULL", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }
}
