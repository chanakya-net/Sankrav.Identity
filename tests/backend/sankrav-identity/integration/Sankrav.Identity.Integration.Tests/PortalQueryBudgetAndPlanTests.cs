using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Portal;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PortalQueryBudgetAndPlanTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Password = "synthetic portal mfa phrase";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    private static readonly string[] RevisionEventArray = ["SecurityRevisionChanged"];
    private static readonly string[] ActiveStatusArray = ["active"];
    private static readonly HashSet<string> GrowingTables =
    [
        with(StringComparer.OrdinalIgnoreCase),
        "AspNetUsers",
        "account_contact",
        "account_audit",
        "account_factor",
        "account_recovery_code",
        "identity_provider_sessions",
        "identity_session_client_bindings",
    ];

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task PortalPagesAndOperations_MeetEveryQueryBudgetOnPopulatedAccount()
    {
        var secretsPath = Path.Combine(_tempDir, $"qb-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            new QueryCountInterceptor());
        using var app = root.WithWebHostBuilder(b => b.UseSetting("Accounts:SmsEnabled", "true"));

        const string email = "budget.user@sankrav.test";
        var actorId = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, db.HostRuntimeConnectionString, email, "Budget User");
        await SeedHeavyAccountHistoryAsync(db.DeployerConnectionString, actorId, sessionCount: 60, alertCount: 55);

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);

        // Warm registry cache once before counting.
        _ = await browser.GetAsync("/Account/SignIn");

        using var monitor = new CommandMonitor();
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Account/SignIn")).StatusCode);
        QueryBudgets.AssertWithinBudget("PortalSignInGet", monitor.Take(), QueryBudgets.PortalSignInGet);

        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Account/Create")).StatusCode);
        QueryBudgets.AssertWithinBudget("PortalCreateGet", monitor.Take(), QueryBudgets.PortalCreateGet);

        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);

        await AssertAuthenticatedPageBudgetsAsync(browser, monitor);
    }

    private static async Task AssertAuthenticatedPageBudgetsAsync(HttpClient browser, CommandMonitor monitor)
    {
        _ = monitor.Take();
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Account")).StatusCode);
        QueryBudgets.AssertWithinBudget("PortalAccountHomeGet", monitor.Take(), QueryBudgets.PortalAccountHomeGet);

        var pdResp = await browser.GetAsync("/Account/PersonalDetails");
        Assert.Equal(HttpStatusCode.OK, pdResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalPersonalDetailsGet", monitor.Take(), QueryBudgets.PortalPersonalDetailsGet);
        var pdHtml = await pdResp.Content.ReadAsStringAsync();

        var secResp = await browser.GetAsync("/Account/Security");
        Assert.Equal(HttpStatusCode.OK, secResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalSecurityGet", monitor.Take(), QueryBudgets.PortalSecurityGet);
        Assert.Contains("beforeTime=", await secResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var devResp = await browser.GetAsync("/Account/Devices");
        Assert.Equal(HttpStatusCode.OK, devResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalDevicesGet", monitor.Take(), QueryBudgets.PortalDevicesGet);
        var devHtml = await devResp.Content.ReadAsStringAsync();
        Assert.Contains("beforeSid=", devHtml, StringComparison.Ordinal);

        using var profForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(pdHtml),
            ["displayName"] = "Budget Updated",
            ["language"] = "hi-IN",
        });
        _ = monitor.Take();
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/PersonalDetails?handler=Profile", profForm)).StatusCode);
        QueryBudgets.AssertWithinBudget("PortalProfileUpdatePost", monitor.Take(), QueryBudgets.PortalProfileUpdatePost);

        using var otherForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(devHtml),
            ["sessionId"] = "heavy-sid-001",
        });
        _ = monitor.Take();
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/Devices?handler=SignOutDevice", otherForm)).StatusCode);
        QueryBudgets.AssertWithinBudget("PortalSignOutDevicePost", monitor.Take(), QueryBudgets.PortalSignOutActionPost);

        using var allForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(devHtml),
            ["confirmed"] = "true",
        });
        _ = monitor.Take();
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/Devices?handler=SignOutEverywhere", allForm)).StatusCode);
        QueryBudgets.AssertWithinBudget("PortalSignOutEverywherePost", monitor.Take(), QueryBudgets.PortalSignOutActionPost);
    }

    [Fact]
    public async Task PortalQueries_ArchiveExecutionPlansWithZeroSequentialScansOnVolumeTables()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        var targetActor = Guid.Parse("60000000-0000-0000-0000-000000000001");
        await SeedVolumePortalTablesAsync(db.DeployerConnectionString, targetActor);

        await using var conn = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await conn.OpenAsync();
        await using var tx = await conn.BeginTransactionAsync();
        var now = DateTimeOffset.UtcNow;

        var cookiePlan = await ExplainAsync(conn, tx, "portal-cookie-validate", AccountCookie.ValidateSql, cmd =>
        {
            cmd.Parameters.AddWithValue("id", targetActor);
            cmd.Parameters.AddWithValue("rev", 2L);
            cmd.Parameters.AddWithValue("sid", "vol-ps-target-1");
            cmd.Parameters.AddWithValue("client_id", "stub-web");
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("touch_cutoff", now.AddMinutes(-5));
            cmd.Parameters.AddWithValue("idle_ext", TimeSpan.FromDays(14));
            cmd.Parameters.AddWithValue("cookie_mode", "remembered");
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(cookiePlan, GrowingTables));

        var personalPlan = await ExplainAsync(conn, tx, "portal-personal-details", PortalStore.PersonalDetailsSql, cmd =>
            cmd.Parameters.AddWithValue("actor", targetActor));
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(personalPlan, GrowingTables));

        var securityPlan = await ExplainAsync(conn, tx, "portal-security-overview", PortalStore.SecurityOverviewSql, cmd =>
        {
            cmd.Parameters.AddWithValue("actor", targetActor);
            cmd.Parameters.AddWithValue("cursor_time", NpgsqlDbType.TimestampTz, DBNull.Value);
            cmd.Parameters.AddWithValue("cursor_id", NpgsqlDbType.Uuid, DBNull.Value);
            cmd.Parameters.AddWithValue("alert_limit", 21);
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(securityPlan, GrowingTables));

        var devicesPlan = await ExplainAsync(conn, tx, "portal-devices-keyset", ProviderSessionStore.GetDevicesKeysetSql, cmd =>
        {
            cmd.Parameters.AddWithValue("actor", targetActor);
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("cursor_time", NpgsqlDbType.TimestampTz, now.AddMinutes(-2));
            cmd.Parameters.AddWithValue("cursor_sid", NpgsqlDbType.Varchar, "vol-ps-target-5");
            cmd.Parameters.AddWithValue("page_limit", 51);
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(devicesPlan, GrowingTables));
        Assert.Contains("ix_identity_provider_sessions_actor_active", devicesPlan, StringComparison.Ordinal);

        await ExplainWritePlansAsync(conn, tx, targetActor, now);
        await tx.RollbackAsync();
    }

    private async Task ExplainWritePlansAsync(NpgsqlConnection conn, NpgsqlTransaction tx, Guid actor, DateTimeOffset now)
    {
        var removePlan = await ExplainAsync(conn, tx, "portal-remove-method", CredentialWriter.RemoveSignInMethodSql, cmd =>
        {
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("owner", actor);
            cmd.Parameters.AddWithValue("rev", 2L);
            cmd.Parameters.AddWithValue("method", "password");
            cmd.Parameters.AddWithValue("contactId", Guid.Empty);
            cmd.Parameters.AddWithValue("id", Guid.Empty);
            cmd.Parameters.AddWithValue("stamp", "STAMP-PLAN-1");
            cmd.Parameters.AddWithValue("rotate", true);
            cmd.Parameters.AddWithValue("noticeUntil", now.AddHours(1));
            cmd.Parameters.AddWithValue("retainUntil", now.AddDays(37));
            cmd.Parameters.Add(new NpgsqlParameter("events", NpgsqlDbType.Array | NpgsqlDbType.Text)
            {
                Value = RevisionEventArray,
            });
            cmd.Parameters.AddWithValue("currentSid", NpgsqlDbType.Varchar, "vol-ps-target-1");
            cmd.Parameters.Add(new NpgsqlParameter("addAmr", NpgsqlDbType.Array | NpgsqlDbType.Text)
            {
                Value = Array.Empty<string>(),
            });
            cmd.Parameters.Add(new NpgsqlParameter("noticeSms", NpgsqlDbType.Array | NpgsqlDbType.Boolean)
            {
                Value = Array.Empty<bool>(),
            });
            cmd.Parameters.Add(new NpgsqlParameter("noticePayloads", NpgsqlDbType.Array | NpgsqlDbType.Bytea)
            {
                Value = Array.Empty<byte[]>(),
            });
            cmd.Parameters.AddWithValue("excludeNoticeContactId", NpgsqlDbType.Uuid, DBNull.Value);
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(removePlan, GrowingTables));

        var signOutAllPlan = await ExplainAsync(conn, tx, "portal-signout-everywhere", CredentialWriter.SignOutEverywhereSql, cmd =>
        {
            BindSignOutEverywherePlanParams(cmd, actor, now);
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(signOutAllPlan, GrowingTables));

        var recoveryPlan = await ExplainAsync(conn, tx, "portal-recovery-consume", MfaStore.ConsumeRecoveryCodeSql, cmd =>
        {
            cmd.Parameters.AddWithValue("actor", actor);
            cmd.Parameters.AddWithValue("digest", new byte[32]);
            cmd.Parameters.AddWithValue("expectedRev", NpgsqlDbType.Bigint, DBNull.Value);
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("client", "c:plan");
            cmd.Parameters.AddWithValue("network", "n:plan");
            cmd.Parameters.AddWithValue("destination", "d:plan");
            cmd.Parameters.AddWithValue("minute", now.AddMinutes(1));
            cmd.Parameters.AddWithValue("hour", now.AddHours(1));
            cmd.Parameters.AddWithValue("day", now.AddDays(1));
            cmd.Parameters.AddWithValue("clientMax", 300);
            cmd.Parameters.AddWithValue("networkMax", 60);
            cmd.Parameters.AddWithValue("accountMax", 20);
            cmd.Parameters.AddWithValue("hourMax", 5);
            cmd.Parameters.AddWithValue("smsMax", 100);
            cmd.Parameters.AddWithValue("nextSend", now.AddSeconds(60));
            cmd.Parameters.AddWithValue("cooldown", NpgsqlDbType.Text, DBNull.Value);
            cmd.Parameters.AddWithValue("hourKey", NpgsqlDbType.Text, DBNull.Value);
            cmd.Parameters.AddWithValue("smsKey", NpgsqlDbType.Text, DBNull.Value);
        });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(recoveryPlan, GrowingTables));
    }

    private static void BindSignOutEverywherePlanParams(NpgsqlCommand cmd, Guid actor, DateTimeOffset now)
    {
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("retainUntil", now.AddDays(37));
        cmd.Parameters.AddWithValue("owner", actor);
        cmd.Parameters.AddWithValue("rev", 3L);
        cmd.Parameters.Add(new NpgsqlParameter("allowed_statuses", NpgsqlDbType.Array | NpgsqlDbType.Text)
        {
            Value = ActiveStatusArray,
        });
        cmd.Parameters.AddWithValue("next_status", NpgsqlDbType.Text, DBNull.Value);
        cmd.Parameters.AddWithValue("stamp", "STAMP-PLAN-2");
        cmd.Parameters.AddWithValue("revoke_sessions", true);
        cmd.Parameters.AddWithValue("disconnect_links", false);
        cmd.Parameters.AddWithValue("revoke_reason", "sign_out_everywhere");
        cmd.Parameters.AddWithValue("event_type", "SecurityRevisionChanged");
        cmd.Parameters.AddWithValue("priority", (short)1);
        cmd.Parameters.AddWithValue("logout_scope", "subject");
        cmd.Parameters.AddWithValue("audit_method", "session");
        cmd.Parameters.AddWithValue("audit_outcome", "sign_out_everywhere");
    }

    private async Task<string> ExplainAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string name,
        string sql,
        Action<NpgsqlCommand> bind)
    {
        await using var cmd = new NpgsqlCommand($"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)\n{sql}", conn, tx);
        bind(cmd);
        var json = Assert.IsType<string>(await cmd.ExecuteScalarAsync());
        var plansDir = Path.Combine(fixture.RepoRoot, "docs/evidence/account-portal/plans");
        Directory.CreateDirectory(plansDir);
        await File.WriteAllTextAsync(Path.Combine(plansDir, $"{name}.json"), json);
        return json;
    }

    private static async Task SeedHeavyAccountHistoryAsync(string deployerCs, Guid actorId, int sessionCount, int alertCount)
    {
        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc,
               last_seen_at_utc, idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            SELECT 'heavy-sid-' || lpad(g::text, 3, '0'), @actor, now() - interval '1 hour', ARRAY['password'], 'remembered',
              'Chrome on Linux', now() - interval '2 hours', now() - (g || ' seconds')::interval,
              now() + interval '14 days', now() + interval '90 days', 2
            FROM generate_series(1, @sessions) g
            ON CONFLICT (session_id) DO NOTHING;

            INSERT INTO public.account_audit (actor, method, outcome, recorded)
            SELECT @actor, 'password', 'accepted', now() - (g || ' seconds')::interval
            FROM generate_series(1, @alerts) g;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("actor", actorId);
        cmd.Parameters.AddWithValue("sessions", sessionCount);
        cmd.Parameters.AddWithValue("alerts", alertCount);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task SeedVolumePortalTablesAsync(string deployerCs, Guid targetActor)
    {
        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public."AspNetUsers"
              ("Id","UserName","NormalizedUserName","Email","NormalizedEmail","EmailConfirmed",
               "PhoneNumberConfirmed","TwoFactorEnabled","LockoutEnabled","AccessFailedCount",
               "SecurityStamp","ConcurrencyStamp","security_revision","display_name","created_at_utc","Status","PasswordHash")
            SELECT ('60000000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid,
              'pvol-' || g, 'PVOL-' || g, 'pvol-' || g || '@sankrav.test', 'PVOL-' || g || '@SANKRAV.TEST',
              true, true, (g = 1), true, 0, 'ST-' || g, 'CN-' || g, 2, 'Portal Vol ' || g, now(), 'active', 'HASH'
            FROM generate_series(1, 2000) g
            ON CONFLICT ("Id") DO NOTHING;

            INSERT INTO public.account_contact (id, actor, kind, original, normalized, notice, state, verified_at)
            SELECT gen_random_uuid(), ('60000000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid,
              'email', 'pvol-' || g || '@sankrav.test', 'PVOL-' || g || '@SANKRAV.TEST', E'\\x010203', 'verified', now()
            FROM generate_series(1, 2000) g
            ON CONFLICT DO NOTHING;

            INSERT INTO public.account_contact (id, actor, kind, original, normalized, notice, state, verified_at)
            VALUES (gen_random_uuid(), @target, 'phone', '+12025550199', '+12025550199', E'\\x010203', 'verified', now())
            ON CONFLICT DO NOTHING;

            INSERT INTO public.account_factor (id, actor, method, label, protected_secret, state, enrolled_at_utc)
            SELECT gen_random_uuid(), ('60000000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid,
              'totp', 'App', decode(repeat('ab', 36), 'hex'), 'active', now()
            FROM generate_series(1, 1000) g
            ON CONFLICT DO NOTHING;

            INSERT INTO public.account_recovery_code (id, actor, batch_id, code_digest, created_at_utc)
            SELECT gen_random_uuid(), ('60000000-0000-0000-0000-' || lpad(to_hex(((g - 1) / 10) + 1), 12, '0'))::uuid,
              gen_random_uuid(), decode(md5(g::text) || md5((g + 99999)::text), 'hex'), now()
            FROM generate_series(1, 5000) g
            ON CONFLICT DO NOTHING;

            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc,
               last_seen_at_utc, idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            SELECT 'vol-ps-' || g, ('60000000-0000-0000-0000-' || lpad(to_hex(((g - 1) / 3) + 1), 12, '0'))::uuid,
              now() - interval '10 minutes', ARRAY['password'], 'remembered', 'Chrome', now() - interval '1 day',
              now() - (g || ' seconds')::interval, now() + interval '14 days', now() + interval '90 days', 2
            FROM generate_series(1, 4000) g
            ON CONFLICT (session_id) DO NOTHING;

            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc,
               last_seen_at_utc, idle_expires_at_utc, absolute_expires_at_utc, security_revision)
            SELECT 'vol-ps-target-' || g, @target, now() - interval '10 minutes', ARRAY['password'], 'remembered',
              'Chrome', now() - interval '1 day', now() - (g || ' minutes')::interval,
              now() + interval '14 days', now() + interval '90 days', 2
            FROM generate_series(1, 60) g
            ON CONFLICT (session_id) DO NOTHING;

            INSERT INTO public.account_audit (actor, method, outcome, recorded)
            SELECT ('60000000-0000-0000-0000-' || lpad(to_hex(((g - 1) / 5) + 1), 12, '0'))::uuid,
              'password', 'accepted', now() - (g || ' seconds')::interval
            FROM generate_series(1, 5000) g;

            ANALYZE public."AspNetUsers", public.account_contact, public.account_factor,
                    public.account_recovery_code, public.identity_provider_sessions, public.account_audit;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("target", targetActor);
        await cmd.ExecuteNonQueryAsync();
    }
}
