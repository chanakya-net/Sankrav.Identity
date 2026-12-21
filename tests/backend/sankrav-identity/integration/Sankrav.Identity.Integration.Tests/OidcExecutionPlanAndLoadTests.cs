using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Oidc;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OidcExecutionPlanAndLoadTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string StubWebRedirect = "https://stub.sankrav.test/signin-callback";
    private const string Password = "synthetic oidc phrase";

    private const string AuthorizeWriteBatchSql = """
        WITH ins_auth AS (
          INSERT INTO public."OpenIddictAuthorizations"
            ("Id", "ApplicationId", "ConcurrencyToken", "CreationDate", "Properties", "Scopes", "Status", "Subject", "Type")
          VALUES
            (@auth_id, @app_id, @conc_a, @now, @props, '["openid"]', 'valid', @subject, 'ad_hoc')
          RETURNING "Id"
        )
        INSERT INTO public."OpenIddictTokens"
          ("Id", "ApplicationId", "AuthorizationId", "ConcurrencyToken", "CreationDate", "ExpirationDate",
           "Payload", "Properties", "ReferenceId", "Status", "Subject", "Type")
        SELECT
          @tok_id, @app_id, ins_auth."Id", @conc_t, @now, @exp,
          'payload', @props, @ref_id, 'valid', @subject, 'urn:openiddict:params:oauth:token-type:authorization_code'
        FROM ins_auth;
        """;

    private static readonly HashSet<string> GrowingTables =
    [
        with(StringComparer.OrdinalIgnoreCase),
        "AspNetUsers",
        "account_contact",
        "OpenIddictTokens",
        "OpenIddictAuthorizations",
        "identity_session_client_bindings",
    ];

    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task OidcQueries_UseIndexesOnVolumeDatasetAndPruneInSingleCommandChunks()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        await SeedProtocolVolumeAsync(db.DeployerConnectionString);

        await using var hostConn = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await hostConn.OpenAsync();
        await using var tx = await hostConn.BeginTransactionAsync();

        await ExplainAuthAndRedemptionPlansAsync(hostConn, tx);

        var replayPlan = await ExplainAsync(
            hostConn, tx, "oidc-replay-revoke",
            OidcRequestStoreContext.ReplayRevokeAndAuditSql,
            cmd =>
            {
                cmd.Parameters.AddWithValue("auth_id", "oidc-auth-4000");
                cmd.Parameters.AddWithValue("now", DateTimeOffset.UtcNow);
                cmd.Parameters.AddWithValue("session_id", "sid-vol-4000");
                cmd.Parameters.AddWithValue("client_id", "stub-web");
                cmd.Parameters.AddWithValue("subject", Guid.Parse("50000000-0000-0000-0000-000000000fa0"));
                cmd.Parameters.AddWithValue("outcome", "replay:stub-web:trace-1");
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(replayPlan, GrowingTables));

        var prunePlan = await ExplainAsync(
            hostConn, tx, "oidc-prune-chunk",
            OidcTokenPruner.PruneChunkSql,
            cmd =>
            {
                cmd.Parameters.AddWithValue("now", DateTimeOffset.UtcNow);
                cmd.Parameters.AddWithValue("auth_cutoff", DateTimeOffset.UtcNow.AddMinutes(-10));
                cmd.Parameters.AddWithValue("batch_size", 500);
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(prunePlan, GrowingTables));
        Assert.Contains("ix_openiddict_tokens_expiration_id", prunePlan, StringComparison.Ordinal);

        await tx.RollbackAsync();

        await using var dataSource = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        var pruner = new OidcTokenPruner(() => dataSource, TimeProvider.System);
        using var monitor = new CommandMonitor();
        var deleted = await pruner.PruneExpiredChunkAsync(200, CancellationToken.None);
        Assert.True(deleted >= 200);
        QueryBudgets.AssertWithinBudget("OidcPruningChunk", monitor.Take(), QueryBudgets.OidcPruningChunk);
    }

    private static async Task ExplainAuthAndRedemptionPlansAsync(NpgsqlConnection hostConn, NpgsqlTransaction tx)
    {
        var authWritePlan = await ExplainAsync(
            hostConn, tx, "oidc-authorize-write",
            AuthorizeWriteBatchSql,
            cmd =>
            {
                cmd.Parameters.AddWithValue("auth_id", "oidc-auth-plan-1");
                cmd.Parameters.AddWithValue("tok_id", "oidc-tok-plan-1");
                cmd.Parameters.AddWithValue("app_id", "10000000-0000-0000-0000-000000000001");
                cmd.Parameters.AddWithValue("conc_a", "conc-a-1");
                cmd.Parameters.AddWithValue("conc_t", "conc-t-1");
                cmd.Parameters.AddWithValue("now", DateTimeOffset.UtcNow);
                cmd.Parameters.AddWithValue("exp", DateTimeOffset.UtcNow.AddMinutes(5));
                cmd.Parameters.AddWithValue("props", "{\"sankrav_sid\":\"sid-plan-1\"}");
                cmd.Parameters.AddWithValue("ref_id", "oidc-ref-plan-1");
                cmd.Parameters.AddWithValue("subject", "50000000-0000-0000-0000-000000000fa0");
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(authWritePlan, GrowingTables));

        var readPlan = await ExplainAsync(
            hostConn, tx, "oidc-redemption-read",
            OidcRequestStoreContext.RedemptionReadByReferenceSql,
            cmd =>
            {
                cmd.Parameters.AddWithValue("token_key", "oidc-ref-4000");
                cmd.Parameters.AddWithValue("client_id", "stub-web");
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(readPlan, GrowingTables));
        Assert.Contains("IX_OpenIddictTokens_ReferenceId", readPlan, StringComparison.Ordinal);

        var writePlan = await ExplainAsync(
            hostConn, tx, "oidc-redemption-write",
            OidcRequestStoreContext.ConditionalConsumeAndBindSql,
            cmd =>
            {
                cmd.Parameters.AddWithValue("now", DateTimeOffset.UtcNow);
                cmd.Parameters.AddWithValue("next_concurrency", "next-c");
                cmd.Parameters.AddWithValue("token_id", "oidc-tok-4000");
                cmd.Parameters.AddWithValue("subject", Guid.Parse("50000000-0000-0000-0000-000000000fa0"));
                cmd.Parameters.AddWithValue("expected_revision", 1L);
                cmd.Parameters.AddWithValue("session_id", "sid-vol-4000");
                cmd.Parameters.AddWithValue("client_id", "stub-web");
                cmd.Parameters.AddWithValue("product", "stub");
                cmd.Parameters.AddWithValue("auth_time", DateTimeOffset.UtcNow);
                cmd.Parameters.AddWithValue("amr", "password");
                cmd.Parameters.AddWithValue("client_revision", 0L);
                cmd.Parameters.AddWithValue("logout_delivery_needed", true);
            });
        Assert.Empty(ExecutionPlanAnalyzer.FindSeqScansOnGrowingTables(writePlan, GrowingTables));
    }

    private static async Task SeedProtocolVolumeAsync(string deployerCs)
    {
        const string volumeSql = """
            INSERT INTO public."AspNetUsers"
              ("Id","UserName","NormalizedUserName","Email","NormalizedEmail","EmailConfirmed",
               "PhoneNumberConfirmed","TwoFactorEnabled","LockoutEnabled","AccessFailedCount",
               "SecurityStamp","ConcurrencyStamp","security_revision","display_name","created_at_utc","Status")
            SELECT ('50000000-0000-0000-0000-'||lpad(to_hex(g),12,'0'))::uuid,
              'oidcvol-'||g||'@sankrav.test','OIDCVOL-'||g||'@SANKRAV.TEST',
              'oidcvol-'||g||'@sankrav.test','OIDCVOL-'||g||'@SANKRAV.TEST',
              true,false,false,true,0,'S'||g,'C'||g,1,'Vol '||g,now(),'active'
            FROM generate_series(1, 5000) g ON CONFLICT DO NOTHING;

            INSERT INTO public."OpenIddictAuthorizations" ("Id","ApplicationId","Subject","Status","Type","CreationDate","Properties")
            SELECT 'oidc-auth-'||g,'10000000-0000-0000-0000-000000000001',
              ('50000000-0000-0000-0000-'||lpad(to_hex(g),12,'0')),
              'valid','ad_hoc', now() - interval '30 minutes',
              '{"sankrav_sid":"sid-vol-'||g||'"}'
            FROM generate_series(1, 5000) g ON CONFLICT DO NOTHING;

            INSERT INTO public."OpenIddictTokens"
              ("Id","ApplicationId","AuthorizationId","Subject","Status","Type",
               "CreationDate","ExpirationDate","ConcurrencyToken","ReferenceId","Properties")
            SELECT 'oidc-tok-'||g,'10000000-0000-0000-0000-000000000001','oidc-auth-'||g,
              ('50000000-0000-0000-0000-'||lpad(to_hex(g),12,'0')),
              'valid','authorization_code',now() - interval '30 minutes',
              CASE WHEN g <= 2500 THEN now() - interval '15 minutes' ELSE now() + interval '5 minutes' END,
              'conc-'||g, 'oidc-ref-'||g, '{"sankrav_sid":"sid-vol-'||g||'"}'
            FROM generate_series(1, 5000) g ON CONFLICT DO NOTHING;

            ANALYZE public."AspNetUsers", public."OpenIddictAuthorizations", public."OpenIddictTokens";
            """;

        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        await using var seed = new NpgsqlCommand(volumeSql, conn);
        await seed.ExecuteNonQueryAsync();
    }

    [Fact]
    public async Task OidcLoadSmoke_MeetsRedemptionP95Under100msTarget()
    {
        const int workers = 6;
        const int flowsPerWorker = 20;

        var secretsPath = Path.Combine(_tempDir, "load-host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "load.oidc@sankrav.test", "Load User");

        var creds = factory.Services.GetRequiredService<IServiceCredentialProvider>();
        var secret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;

        var browsers = new HttpClient[workers];
        var stubs = new StubOidcClient[workers];
        try
        {
            for (var w = 0; w < workers; w++)
            {
                (browsers[w], stubs[w]) = await CreateWarmWorkerAsync(factory, secret, w);
            }

            var authBag = new ConcurrentBag<double>();
            var redeemBag = new ConcurrentBag<double>();
            var totalSw = Stopwatch.StartNew();
            await Task.WhenAll(Enumerable.Range(0, workers).Select(w => RunWorkerFlowsAsync(
                stubs[w], secret, w, flowsPerWorker, authBag, redeemBag)));
            totalSw.Stop();

            ReportAndAssertLoad(workers, flowsPerWorker, authBag, redeemBag, totalSw.Elapsed.TotalSeconds);
        }
        finally
        {
            foreach (var b in browsers)
            {
                b?.Dispose();
            }
        }
    }

    private static async Task<(HttpClient Browser, StubOidcClient Stub)> CreateWarmWorkerAsync(
        IdentityHostFactory factory,
        string secret,
        int workerId)
    {
        var browser = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var stub = new StubOidcClient(browser);
        var pkce = StubOidcClient.CreatePkce();
        var (p, l) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid profile email", $"s0-{workerId}", $"n0-{workerId}", pkce.Challenge)));
        var (c0, _) = await stub.SignInAndAuthorizeAsync(
            l, await p.Content.ReadAsStringAsync(), "load.oidc@sankrav.test", Password, StubWebRedirect);
        var initRedeem = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, c0, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, initRedeem.StatusCode);
        return (browser, stub);
    }

    private static void ReportAndAssertLoad(
        int workers,
        int flowsPerWorker,
        ConcurrentBag<double> authBag,
        ConcurrentBag<double> redeemBag,
        double elapsedSeconds)
    {
        var authMs = authBag.OrderBy(x => x).ToList();
        var redeemMs = redeemBag.OrderBy(x => x).ToList();
        var totalFlows = workers * flowsPerWorker;
        var authP95 = Percentile(authMs, 0.95);
        var redeemP50 = Percentile(redeemMs, 0.50);
        var redeemP95 = Percentile(redeemMs, 0.95);
        var redeemP99 = Percentile(redeemMs, 0.99);
        var throughput = totalFlows / elapsedSeconds;

        Console.WriteLine(string.Format(
            CultureInfo.InvariantCulture,
            "OIDC_LOAD workers={0} samples={1} auth_p95={2:F2}ms "
            + "redeem_p50={3:F2}ms redeem_p95={4:F2}ms redeem_p99={5:F2}ms flows_per_sec={6:F2}",
            workers, totalFlows, authP95, redeemP50, redeemP95, redeemP99, throughput));
        Assert.Equal(totalFlows, redeemMs.Count);
        Assert.True(redeemP95 < 100.0, $"Redemption p95 {redeemP95:F2}ms exceeded 100ms target.");
    }

    private static async Task RunWorkerFlowsAsync(
        StubOidcClient stub,
        string secret,
        int workerId,
        int count,
        ConcurrentBag<double> authBag,
        ConcurrentBag<double> redeemBag)
    {
        for (var i = 0; i < count; i++)
        {
            var pkce = StubOidcClient.CreatePkce();
            var url = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
                "stub-web", StubWebRedirect, "openid profile email", $"st-{workerId}-{i}", $"nc-{workerId}-{i}", pkce.Challenge));
            var tAuth = Stopwatch.StartNew();
            var (code, _) = await stub.AuthorizeWithCookieAsync(url, StubWebRedirect);
            tAuth.Stop();

            var tRedeem = Stopwatch.StartNew();
            var tok = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, code, pkce.Verifier, secret));
            tRedeem.Stop();
            Assert.Equal(HttpStatusCode.OK, tok.StatusCode);

            authBag.Add(tAuth.Elapsed.TotalMilliseconds);
            redeemBag.Add(tRedeem.Elapsed.TotalMilliseconds);
        }
    }

    private static double Percentile(List<double> sorted, double p)
    {
        var idx = Math.Clamp((int)Math.Ceiling(p * sorted.Count) - 1, 0, sorted.Count - 1);
        return sorted[idx];
    }

    private static async Task<string> ExplainAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string name,
        string sql,
        Action<NpgsqlCommand> bind)
    {
        await using var cmd = new NpgsqlCommand($"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}", conn, tx);
        bind(cmd);
        var json = Convert.ToString(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture) ?? "[]";
        var dir = Environment.GetEnvironmentVariable("IDENTITY_PLAN_DIR");
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
            await File.WriteAllTextAsync(Path.Combine(dir, $"{name}.json"), json);
        }

        return json;
    }
}
