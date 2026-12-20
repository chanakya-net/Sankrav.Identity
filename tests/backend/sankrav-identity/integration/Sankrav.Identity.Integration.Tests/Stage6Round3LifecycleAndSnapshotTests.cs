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
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6Round3LifecycleAndSnapshotTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // Medium #5: Disconnected product cannot terminate the user's central session.
    [Fact]
    public async Task DisconnectedProduct_CannotTerminateCentralSession()
    {
        var (db, host) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var sub = actorId.ToString("D");

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-disc-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-disc-1", "garage-web-local", "garage", 1));

        using (var scope = host.Services.CreateScope())
        {
            var signals = scope.ServiceProvider.GetRequiredService<ISignalService>();
            var linked = await signals.ProcessAsync("retail", new Signal("sig-l1", sub, SignalTypes.LinkEstablished), default);
            Assert.False(linked.IsError);
            var disc = await signals.ProcessAsync("retail", new Signal("sig-d1", sub, SignalTypes.ApplicationDisconnect), default);
            Assert.False(disc.IsError);
        }

        using (var scope = host.Services.CreateScope())
        {
            var backend = scope.ServiceProvider.GetRequiredService<IBackendSessionService>();
            var term = await backend.TerminateAsync("retail", new Binding(sub, "sid-disc-1"), default);
            Assert.True(term.IsError);
            Assert.Equal(Errors.Events.SessionNotBound.Code, term.FirstError.Code);
        }

        await Stage6SessionsEventsLogoutIntegrationTests.AssertSessionAndRevisionStateAsync(
            db.DeployerConnectionString, actorId, expectedRev: 1, "sid-disc-1", expectActive: true);
    }

    // Medium #6: Withdrawing contact verification guards last verified login contact, bumps security_revision,
    // revokes active sessions, emits VerificationWithdrawn + SecurityRevisionChanged, and clears flags when disabled.
    [Fact]
    public async Task WithdrawContactVerification_GuardsLastContact_RevokesSessionsAndBumpsRevision()
    {
        var (db, host) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.withdraw@sankrav.test", "Stage6 Withdraw");
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-wd-1", "retail-web-local", "retail", 1));
        var emailContactId = await GetContactIdByKindAsync(db.DeployerConnectionString, actorId, "email");
        var initialRev = await ReadRevisionAsync(db.DeployerConnectionString, actorId);

        // 1. Active account with ONLY 1 verified login contact -> REFUSED!
        using (var scope = host.Services.CreateScope())
        {
            var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
            var refused = await lifecycle.WithdrawContactVerificationAsync(actorId, emailContactId, "Bounce", "ops:wd", default);
            Assert.True(refused.IsError);
            Assert.Equal(Errors.Events.AccountTransitionInvalid.Code, refused.FirstError.Code);
        }

        await Stage6SessionsEventsLogoutIntegrationTests.AssertSessionAndRevisionStateAsync(
            db.DeployerConnectionString, actorId, expectedRev: initialRev, "sid-wd-1", expectActive: true);

        // 2. Add a second verified phone contact -> withdrawing email SUCCEEDS, bumps revision & revokes sessions!
        var phoneContactId = await SeedVerifiedPhoneAsync(db.DeployerConnectionString, actorId, "+919999000022");
        using (var scope = host.Services.CreateScope())
        {
            var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
            var ok = await lifecycle.WithdrawContactVerificationAsync(actorId, emailContactId, "Bounce", "ops:wd", default);
            Assert.False(ok.IsError);
            Assert.Equal(2L, ok.Value);
        }

        await Stage6SessionsEventsLogoutIntegrationTests.AssertSessionAndRevisionStateAsync(
            db.DeployerConnectionString, actorId, expectedRev: initialRev + 1, "sid-wd-1", expectActive: false);

        // 3. Disable account, then withdraw last verified phone -> succeeds, and re-enabling restores 'pending'!
        using (var scope = host.Services.CreateScope())
        {
            var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
            Assert.False((await lifecycle.DisableAccountAsync(actorId, "Compromise", "ops:wd", default)).IsError);
            var wdPhone = await lifecycle.WithdrawContactVerificationAsync(actorId, phoneContactId, "Reassigned", "ops:wd", default);
            Assert.False(wdPhone.IsError);
            var enabled = await lifecycle.EnableAccountAsync(actorId, "Cleared", "ops:wd", default);
            Assert.False(enabled.IsError);
            Assert.Equal("pending", enabled.Value.Status);
        }
    }

    // Low #1 & Low #2: Expiry sweep continues past a locked user in a chunk; Snapshot performs 0 writes after
    // SignOutEverywhere and parallel orphan repairs create 0 duplicate rows.
    [Fact]
    public async Task ExpirySweepContinuesPastLockedUser_AndSnapshotZeroWritesAfterSignOutEverywhere()
    {
        var (db, host) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var userA = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var userB = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.sweep@sankrav.test", "Sweep User");

        await AssertExpirySweepDrainsPastLockedUserAsync(db.DeployerConnectionString, host, userA, userB);
        await AssertSnapshotZeroWritesAndParallelRepairSafeAsync(db.DeployerConnectionString, host, http, userA, userB);
    }

    private static async Task AssertExpirySweepDrainsPastLockedUserAsync(
        string cs, IdentityHostFactory host, Guid userA, Guid userB)
    {
        await SeedExpiredSessionsAsync(cs, userA, "lk-a", 1, 1, TimeSpan.FromHours(5));
        await SeedExpiredSessionsAsync(cs, userB, "lk-b", 120, 1, TimeSpan.FromHours(1));

        await using var lockConn = new NpgsqlConnection(cs);
        await lockConn.OpenAsync();
        await using var lockTx = await lockConn.BeginTransactionAsync();
        const string lockSql = "SELECT 1 FROM public.\"AspNetUsers\" WHERE \"Id\"=@a FOR UPDATE";
        await using (var lockCmd = new NpgsqlCommand(lockSql, lockConn, lockTx))
        {
            lockCmd.Parameters.AddWithValue("a", userA);
            _ = await lockCmd.ExecuteScalarAsync();
        }

        using var sweeperSvc = new SessionExpirySweeperService(
            host.Services,
            Options.Create(new SessionsEventsOptions { SessionExpirySweepBatchSize = 50 }),
            NullLogger<SessionExpirySweeperService>.Instance);
        Assert.Equal(120, await sweeperSvc.DrainDueSessionsAsync(default));
        await lockTx.RollbackAsync();
    }

    private static async Task AssertSnapshotZeroWritesAndParallelRepairSafeAsync(
        string cs, IdentityHostFactory host, HttpClient http, Guid userA, Guid userB)
    {
        var revB = await ReadRevisionAsync(cs, userB);
        for (var i = 1; i <= 5; i++)
        {
            await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
                cs, new(userB, $"sid-soe-{i}", "retail-web-local", "retail", revB));
        }

        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutEverywhereAsync(userB, revB, default)).IsError);
        }

        var countBefore = await CountTotalOutboxRowsAsync(cs, "retail");
        var snap = await FetchSnapshotAsync(host, http, 0);
        Assert.NotEmpty(snap.Items);
        Assert.Equal(countBefore, await CountTotalOutboxRowsAsync(cs, "retail"));

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(userA, "sid-par-orphan", "retail-web-local", "retail", 1));
        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            Assert.False((await sessions.SignOutSessionAsync(userA, "sid-par-orphan", "sign_out_here", default)).IsError);
        }

        await DeleteOutboxBySidAsync(cs, "retail", "sid-par-orphan");
        var parallelTasks = Enumerable.Range(0, 4).Select(_ => FetchSnapshotAsync(host, http, 0)).ToArray();
        _ = await Task.WhenAll(parallelTasks);
        Assert.Equal(1, await CountOutboxBySidAsync(cs, "retail", "sid-par-orphan"));
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host)> CreateStackAsync()
    {
        var hostSecrets = Path.Combine(_tempDir, $"h-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: hostSecrets);
        var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host);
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

    private static async Task<long> ReadRevisionAsync(string cs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT security_revision FROM public.\"AspNetUsers\" WHERE \"Id\"=@a", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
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
                   now() - interval '2 days', now() - interval '2 days', @exp, now() + interval '1 day', @rev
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

    private static async Task<Snapshot> FetchSnapshotAsync(IdentityHostFactory host, HttpClient http, long after)
    {
        using var scope = host.Services.CreateScope();
        var creds = scope.ServiceProvider.GetRequiredService<IServiceCredentialProvider>();
        var key = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        using var req = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/snapshot?after={after}&limit=50");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
        using var res = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        return JsonSerializer.Deserialize(await res.Content.ReadAsStringAsync(), ContractJson.Default.Snapshot)!;
    }

    private static async Task<int> CountTotalOutboxRowsAsync(string cs, string product)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT count(*) FROM public.identity_event_outbox WHERE product=@p", conn);
        cmd.Parameters.AddWithValue("p", product);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }

    private static async Task DeleteOutboxBySidAsync(string cs, string product, string sid)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "DELETE FROM public.identity_event_outbox WHERE product=@p AND logout_sid=@s", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("s", sid);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<int> CountOutboxBySidAsync(string cs, string product, string sid)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT count(*) FROM public.identity_event_outbox WHERE product=@p AND logout_sid=@s", conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("s", sid);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }
}
