using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed partial class OperatorAdminTests(SharedPostgresFixture fixture)
{
    private const string Password = "local operator test password";
    private const string Prefix = "/admin/v1/";
    private static readonly Guid Alice = Guid.Parse("20000000-0000-0000-0000-000000000001");
    private static readonly string[] Grants =
    [
        "users.read", "users.enable", "users.disable", "users.close", "users.withdraw-contact-verification", "audit.read",
        "applications.read", "applications.manage", "settings.read", "settings.manage",
        "keys.read", "keys.manage", "events.read", "events.manage", "sessions.read", "sessions.revoke", "audit.export",
        "operators.read", "operators.invite", "operators.manage", "operators.recover", "roles.read", "roles.propose", "roles.approve"
    ];

    [Fact]
    public async Task OperatorStepUp_BindsIntentRotatesSessionAndSurvivesIdenticalReceiptRetry()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        var first = await LoginAsync(browser, app.Credentials());
        var target = Guid.NewGuid();
        var version = Guid.NewGuid();
        await app.SqlAsync($"""
            INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
            VALUES ('{target:D}','target','{version:D}','active',ARRAY['users.read'],ARRAY['*']);
            """);
        var proposal = new OperatorProposal(Guid.NewGuid(), target, version, "grants", ["users.read"], ["*"], "Review access");
        var proof = new StepUp(Password, app.Credentials().Code, "roles.propose", proposal.OperationId,
            OperatorManagement.Intent(proposal));
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("grant-proposals", proposal)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("session/step-up", proof)).StatusCode);
        await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='operator'");
        var response = await browser.PostAsJsonAsync("session/step-up", proof with { Code = app.Credentials().Code });
        response.EnsureSuccessStatusCode();
        var fresh = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrf").GetString()!;
        Assert.NotEqual(first, fresh);
        SetToken(browser, first);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("grant-proposals", proposal)).StatusCode);
        SetToken(browser, fresh);
        var changed = proposal with { Reason = "Changed intent" };
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("grant-proposals", changed)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsJsonAsync("grant-proposals", proposal)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsJsonAsync("grant-proposals", proposal)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync("grant-proposals", changed)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("operator-receipts/" + proposal.OperationId)).StatusCode);
        await app.SqlAsync("UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='operator'");
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("session")).StatusCode);
    }

    [Fact]
    public async Task OperatorSession_RequiresBoundCsrfAndMfa_AndHonoursGrantsAndLogout()
    {
        await using var app = await CreateSutAsync(readOnly: true);
        using var browser = app.Browser();
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("session")).StatusCode);
        var input = app.Credentials();
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("session/login", input)).StatusCode);
        var anon = await StartAsync(browser);
        var wrong = input with { Password = Password + "wrong" };
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.PostAsJsonAsync("session/login", wrong)).StatusCode);
        var signed = await LoginAsync(browser, input);
        Assert.NotEqual(anon, signed);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.GetAsync("keys")).StatusCode);
        var change = new AccountChange(Alice, 1, Guid.NewGuid(), "disable", "Security hold");
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(browser, change)).StatusCode);
        using var other = app.Browser();
        await StartAsync(other);
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.PostAsJsonAsync("session/login", input)).StatusCode);
        SetToken(browser, anon);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("session/logout", new { })).StatusCode);
        SetToken(browser, signed);
        Assert.Equal(HttpStatusCode.NoContent, (await browser.PostAsJsonAsync("session/logout", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("session")).StatusCode);
    }

    [Fact]
    public async Task MaskedSearchAndConditionalTransitions_CommitOneReceiptAndRejectStaleOrConflictingCommands()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var matches = await browser.PostAsJsonAsync("users/search", new { query = "alice", state = "all" });
        var body = await matches.Content.ReadAsStringAsync();
        Assert.DoesNotContain("alice@sankrav.test", body, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("a***e@sankrav.test", body, StringComparison.Ordinal);
        var change = new AccountChange(Alice, 1, Guid.NewGuid(), "disable", "Security hold");
        var first = await PostProvedAsync(app, browser, change);
        first.EnsureSuccessStatusCode();
        var receipt = await first.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("disabled", receipt.GetProperty("account").GetProperty("state").GetString());
        Assert.Equal("pending", receipt.GetProperty("delivery").GetString());
        Assert.Equal(HttpStatusCode.OK, (await PostProvedAsync(app, browser, change)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await PostProvedAsync(app, browser, change with { Reason = "Changed" })).StatusCode);
        var stale = change with { Action = "enable", OperationId = Guid.NewGuid() };
        Assert.Equal(HttpStatusCode.Conflict, (await PostProvedAsync(app, browser, stale)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostProvedAsync(app, browser, stale with { Revision = 2 })).StatusCode);
        var replay = await browser.GetFromJsonAsync<JsonElement>("receipts/" + change.OperationId);
        Assert.Equal(2, replay.GetProperty("account").GetProperty("revision").GetInt64());
        var close = change with { Action = "close", OperationId = Guid.NewGuid(), Revision = 3 };
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(browser, close)).StatusCode);
        await app.SqlAsync("UPDATE identity_feature_switches SET enabled=true WHERE name='closure_processing'");
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(browser, close)).StatusCode);
        var history = await browser.GetFromJsonAsync<JsonElement>("audit");
        Assert.Single(history.GetProperty("items").EnumerateArray(), item => item.GetProperty("title").GetString() == "disable");
    }

    [Fact]
    public async Task ContactWithdrawal_PreservesLastLoginAndDoesNotExposePasswordHashes()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var contact = Guid.Parse("20000000-0000-0000-0000-000000000099");
        var change = new AccountChange(Alice, 1, Guid.NewGuid(), "withdraw-contact-verification", "Verified case", contact);
        Assert.Equal(HttpStatusCode.Conflict, (await PostProvedAsync(app, browser, change)).StatusCode);
        var hold = new AccountChange(Alice, 1, Guid.NewGuid(), "disable", "Security hold");
        Assert.Equal(HttpStatusCode.OK, (await PostProvedAsync(app, browser, hold)).StatusCode);
        var result = await PostProvedAsync(app, browser, change with { Revision = 2 });
        result.EnsureSuccessStatusCode();
        var receipt = await result.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(3, receipt.GetProperty("account").GetProperty("revision").GetInt64());
        await using var conn = new NpgsqlConnection(app.Runtime);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT \"PasswordHash\" FROM \"AspNetUsers\"", conn);
        var failure = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteScalarAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, failure.SqlState);
    }

    [Fact]
    public async Task Workspaces_UseRealRegistryVersionsAndPreventRepeatedWrites()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("keys")).StatusCode);
        foreach (var area in new[] { "applications", "settings", "events" })
        {
            var list = await browser.GetFromJsonAsync<JsonElement>(area);
            var row = list.GetProperty("items").EnumerateArray().First(r => r.GetProperty("actions").GetArrayLength() > 0);
            var change = new PlatformChange(Guid.NewGuid(), row.GetProperty("id").GetString()!,
                row.GetProperty("actions")[0].GetString()!, "Operational review", row.GetProperty("version").GetString()!);
            (await PostPlatformAsync(app, browser, area, change)).EnsureSuccessStatusCode();
            (await PostPlatformAsync(app, browser, area, change)).EnsureSuccessStatusCode();
            var stale = change with { OperationId = Guid.NewGuid() };
            Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, area, stale)).StatusCode);
        }
    }

    [Fact]
    public async Task StaleMfaCannotMutateAndSessionPollingDoesNotResetIdleTime()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        await app.SqlAsync("UPDATE admin.session SET created=now()-interval '6 minutes'");
        var change = new AccountChange(Alice, 1, Guid.NewGuid(), "disable", "Security hold");
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(browser, change)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("receipts/" + change.OperationId)).StatusCode);
        await app.SqlAsync("UPDATE admin.session SET last_seen=now()-interval '16 minutes',created=now()-interval '17 minutes'");
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("session")).StatusCode);
    }

    [Fact]
    public async Task OidcKeyRegistration_RequiresHostVerificationBeforePromotion()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var input = new PlatformChange(Guid.NewGuid(), "oidc:kid-test-admin", "register-next", "Rotation test", "new");
        (await PostPlatformAsync(app, browser, "keys", input)).EnsureSuccessStatusCode();
        var keys = await browser.GetFromJsonAsync<JsonElement>("keys");
        var key = Assert.Single(keys.GetProperty("items").EnumerateArray(), k => k.GetProperty("id").GetString() == input.Id);
        Assert.Equal("Next", key.GetProperty("status").GetString());
        var promote = input with { OperationId = Guid.NewGuid(), Action = "promote", Version = key.GetProperty("version").GetString()! };
        Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "keys", promote)).StatusCode);
    }

    [Fact]
    public async Task DisablingRevokesLiveBindingAndReplayOnlyRequeuesTheRequestedRetainedPositionOnce()
    {
        await using var app = await CreateSutAsync();
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            app.Owner, new(Alice, "operator-synthetic", "retail-web-local", "retail", 1));
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var hold = new AccountChange(Alice, 1, Guid.NewGuid(), "disable", "Security hold");
        (await PostProvedAsync(app, browser, hold)).EnsureSuccessStatusCode();
        (await PostProvedAsync(app, browser, new(Alice, 2, Guid.NewGuid(), "enable", "Security hold released"))).EnsureSuccessStatusCode();
        await using var conn = new NpgsqlConnection(app.Owner);
        await conn.OpenAsync();
        await using var check = conn.CreateCommand();
        check.CommandText = """
            SELECT count(*) FROM identity_provider_sessions s
            JOIN identity_session_client_bindings b USING (session_id)
            JOIN identity_session_tombstones t USING (session_id)
            WHERE s.session_id='operator-synthetic' AND s.revoked_at_utc IS NOT NULL AND b.revoked_at_utc IS NOT NULL
            """;
        Assert.Equal(1L, await check.ExecuteScalarAsync());
        var replay = new PlatformChange(Guid.NewGuid(), "product_events:retail", "replay", "Recovery drill", "0") { From = 1, To = 1 };
        Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "events", replay)).StatusCode);
        await app.SqlAsync("""
            UPDATE identity_event_outbox SET status='delivered', attempts=2, delivered_at_utc=now(), event_delivered_at_utc=now()
            WHERE product='retail'
            """);
        foreach (var end in new[] { 0L, 3L, 501L })
        {
            Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "events", replay with { To = end })).StatusCode);
        }
        (await PostPlatformAsync(app, browser, "events", replay)).EnsureSuccessStatusCode();
        (await PostPlatformAsync(app, browser, "events", replay)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "events", replay with { To = 2 })).StatusCode);
        check.CommandText = """
            SELECT string_agg(status || ':' || attempts, ',' ORDER BY stream_position)
            FROM identity_event_outbox WHERE product='retail'
            """;
        Assert.Equal("pending:0,delivered:2", await check.ExecuteScalarAsync());
        check.CommandText = "SELECT count(*) FROM admin.audit WHERE action='events.replay'";
        Assert.Equal(1L, await check.ExecuteScalarAsync());
    }

    private static async Task<HttpResponseMessage> PostProvedAsync(OperatorHost app, HttpClient browser, AccountChange change)
    {
        await ProveAsync(app, browser, "users." + change.Action, change.OperationId, AccountCommands.Intent(change));
        return await PostAsync(browser, change);
    }

    private static async Task<HttpResponseMessage> PostPlatformAsync(
        OperatorHost app, HttpClient browser, string area, PlatformChange change)
    {
        await ProveAsync(app, browser, area + ".manage", change.OperationId, WorkspaceEndpoints.Intent(area, change));
        return await browser.PostAsJsonAsync(area, change);
    }

    internal static async Task ProveAsync(OperatorHost app, HttpClient browser, string grant, Guid operationId, string intent)
    {
        // Advance the synthetic factor window without waiting thirty seconds per operation.
        await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='operator'");
        var response = await browser.PostAsJsonAsync("session/step-up",
            new StepUp(Password, app.Credentials().Code, grant, operationId, intent));
        response.EnsureSuccessStatusCode();
        var value = await response.Content.ReadFromJsonAsync<JsonElement>();
        SetToken(browser, value.GetProperty("csrf").GetString()!);
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient browser, AccountChange change) =>
        browser.PostAsJsonAsync($"users/{change.Id}/{change.Action}", change);

    internal static async Task<string> StartAsync(HttpClient browser)
    {
        var start = await browser.GetFromJsonAsync<JsonElement>("session/start");
        var token = start.GetProperty("csrf").GetString()!;
        SetToken(browser, token);
        return token;
    }

    internal static async Task<string> LoginAsync(HttpClient browser, Login input)
    {
        var result = await browser.PostAsJsonAsync("session/login", input);
        result.EnsureSuccessStatusCode();
        var value = await result.Content.ReadFromJsonAsync<JsonElement>();
        var token = value.GetProperty("csrf").GetString()!;
        SetToken(browser, token);
        return token;
    }

    internal static void SetToken(HttpClient browser, string value)
    {
        browser.DefaultRequestHeaders.Remove("X-CSRF");
        browser.DefaultRequestHeaders.Add("X-CSRF", value);
    }

    internal async Task<OperatorHost> CreateSutAsync(bool readOnly = false, ProvisionedDatabase? database = null)
    {
        var db = database ?? await fixture.CreateMigratedDatabaseAsync();
        var source = new NpgsqlConnectionStringBuilder(fixture.AdminConnectionString) { Database = db.DatabaseName };
        await using var admin = new NpgsqlConnection(source.ConnectionString);
        await admin.OpenAsync();
        var sql = """
            DO $$ BEGIN
                IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='identity_admin_runtime') THEN
                    CREATE ROLE identity_admin_runtime LOGIN PASSWORD 'admin-test-only';
                END IF;
                IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='identity_operator_auth') THEN
                    CREATE ROLE identity_operator_auth LOGIN PASSWORD 'operator-auth-test-only';
                END IF;
            END $$;
            SET ROLE identity_deployer;
            """;
        foreach (var name in new[] { "admin.sql", "admin-workspaces.sql", "server-changes.sql" })
        {
            sql += "\n" + await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "scripts/db", name));
        }
        sql += """

            INSERT INTO identity_product_links(product,actor,state,linked_at_utc,updated_at_utc)
            VALUES ('retail','20000000-0000-0000-0000-000000000001','active',now(),now());
            INSERT INTO account_contact(id,actor,kind,original,normalized,notice,state,verified_at)
            VALUES ('20000000-0000-0000-0000-000000000099','20000000-0000-0000-0000-000000000001',
                'email','alice@sankrav.test','ALICE@SANKRAV.TEST',decode('01','hex'),'verified',now());
            """;
        await using var command = new NpgsqlCommand(sql, admin);
        await command.ExecuteNonQueryAsync();
        source.Username = "identity_admin_runtime";
        source.Password = "admin-test-only";
        var key = RandomNumberGenerator.GetBytes(20);
        await SeedAsync(admin, key, readOnly);
        var authentication = new NpgsqlConnectionStringBuilder(source.ConnectionString)
        {
            Username = "identity_operator_auth",
            Password = "operator-auth-test-only"
        };
        return new OperatorHost(source.ConnectionString, db.DeployerConnectionString, authentication.ConnectionString, key);
    }

    private static async Task SeedAsync(NpgsqlConnection conn, byte[] key, bool readOnly)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH principal AS (
                INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
                VALUES ($1,'operator',$2,'active',$3,ARRAY['*']) RETURNING id
            )
            INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret) SELECT id,$4,$5 FROM principal
            """;
        cmd.Parameters.AddWithValue(Guid.NewGuid());
        cmd.Parameters.AddWithValue(Guid.NewGuid());
        cmd.Parameters.AddWithValue(readOnly ? Grants[..1] : Grants);
        cmd.Parameters.AddWithValue(new PasswordHasher<string>().HashPassword("operator", Password));
        cmd.Parameters.AddWithValue(TotpAlgorithm.Base32Encode(key));
        await cmd.ExecuteNonQueryAsync();
    }

    internal sealed class OperatorHost(string runtime, string owner, string authentication, byte[] key)
        : WebApplicationFactory<AdminProgram>
    {
        internal string Runtime => runtime;
        internal string Owner => owner;

        internal HttpClient Browser() => CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost" + Prefix),
            AllowAutoRedirect = false
        });

        internal Login Credentials() =>
            new("operator", Password, TotpAlgorithm.ComputeCode(key, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30));

        internal async Task SqlAsync(string sql)
        {
            await using var conn = new NpgsqlConnection(owner);
            await conn.OpenAsync();
            await using var command = new NpgsqlCommand(sql, conn);
            await command.ExecuteNonQueryAsync();
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseSetting("ConnectionStrings:IdentityDb", runtime);
            builder.UseSetting("ConnectionStrings:OperatorAuthenticationDb", authentication);
        }
    }
}
