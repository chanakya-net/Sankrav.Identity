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
        "keys.read", "keys.manage", "events.read", "events.manage"
    ];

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
        var first = await PostAsync(browser, change);
        first.EnsureSuccessStatusCode();
        var receipt = await first.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("disabled", receipt.GetProperty("account").GetProperty("state").GetString());
        Assert.Equal("pending", receipt.GetProperty("delivery").GetString());
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(browser, change)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await PostAsync(browser, change with { Reason = "Changed" })).StatusCode);
        var stale = change with { Action = "enable", OperationId = Guid.NewGuid() };
        Assert.Equal(HttpStatusCode.Conflict, (await PostAsync(browser, stale)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(browser, stale with { Revision = 2 })).StatusCode);
        var replay = await browser.GetFromJsonAsync<JsonElement>("receipts/" + change.OperationId);
        Assert.Equal(2, replay.GetProperty("account").GetProperty("revision").GetInt64());
        var close = change with { Action = "close", OperationId = Guid.NewGuid(), Revision = 3 };
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(browser, close)).StatusCode);
        await app.SqlAsync("UPDATE identity_feature_switches SET enabled=true WHERE name='closure_processing'");
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(browser, close)).StatusCode);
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
        Assert.Equal(HttpStatusCode.Conflict, (await PostAsync(browser, change)).StatusCode);
        var hold = new AccountChange(Alice, 1, Guid.NewGuid(), "disable", "Security hold");
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(browser, hold)).StatusCode);
        var result = await PostAsync(browser, change with { Revision = 2 });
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
            var change = new
            {
                operationId = Guid.NewGuid(),
                id = row.GetProperty("id").GetString(),
                action = row.GetProperty("actions")[0].GetString(),
                reason = "Operational review",
                version = row.GetProperty("version").GetString()
            };
            (await browser.PostAsJsonAsync(area, change)).EnsureSuccessStatusCode();
            (await browser.PostAsJsonAsync(area, change)).EnsureSuccessStatusCode();
            var stale = change with { operationId = Guid.NewGuid() };
            Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync(area, stale)).StatusCode);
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
        (await browser.PostAsJsonAsync("keys", input)).EnsureSuccessStatusCode();
        var keys = await browser.GetFromJsonAsync<JsonElement>("keys");
        var key = Assert.Single(keys.GetProperty("items").EnumerateArray(), k => k.GetProperty("id").GetString() == input.Id);
        Assert.Equal("Next", key.GetProperty("status").GetString());
        var promote = input with { OperationId = Guid.NewGuid(), Action = "promote", Version = key.GetProperty("version").GetString()! };
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync("keys", promote)).StatusCode);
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
        (await PostAsync(browser, hold)).EnsureSuccessStatusCode();
        (await PostAsync(browser, new(Alice, 2, Guid.NewGuid(), "enable", "Security hold released"))).EnsureSuccessStatusCode();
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
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync("events", replay)).StatusCode);
        await app.SqlAsync("""
            UPDATE identity_event_outbox SET status='delivered', attempts=2, delivered_at_utc=now(), event_delivered_at_utc=now()
            WHERE product='retail'
            """);
        foreach (var end in new[] { 0L, 3L, 501L })
        {
            Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync("events", replay with { To = end })).StatusCode);
        }
        (await browser.PostAsJsonAsync("events", replay)).EnsureSuccessStatusCode();
        (await browser.PostAsJsonAsync("events", replay)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync("events", replay with { To = 2 })).StatusCode);
        check.CommandText = """
            SELECT string_agg(status || ':' || attempts, ',' ORDER BY stream_position)
            FROM identity_event_outbox WHERE product='retail'
            """;
        Assert.Equal("pending:0,delivered:2", await check.ExecuteScalarAsync());
        check.CommandText = "SELECT count(*) FROM admin.audit WHERE action='events.replay'";
        Assert.Equal(1L, await check.ExecuteScalarAsync());
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient browser, AccountChange change) =>
        browser.PostAsJsonAsync($"users/{change.Id}/{change.Action}", change);

    private static async Task<string> StartAsync(HttpClient browser)
    {
        var start = await browser.GetFromJsonAsync<JsonElement>("session/start");
        var token = start.GetProperty("csrf").GetString()!;
        SetToken(browser, token);
        return token;
    }

    private static async Task<string> LoginAsync(HttpClient browser, Login input)
    {
        var result = await browser.PostAsJsonAsync("session/login", input);
        result.EnsureSuccessStatusCode();
        var value = await result.Content.ReadFromJsonAsync<JsonElement>();
        var token = value.GetProperty("csrf").GetString()!;
        SetToken(browser, token);
        return token;
    }

    private static void SetToken(HttpClient browser, string value)
    {
        browser.DefaultRequestHeaders.Remove("X-CSRF");
        browser.DefaultRequestHeaders.Add("X-CSRF", value);
    }

    private async Task<OperatorHost> CreateSutAsync(bool readOnly = false)
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var source = new NpgsqlConnectionStringBuilder(fixture.AdminConnectionString) { Database = db.DatabaseName };
        await using var admin = new NpgsqlConnection(source.ConnectionString);
        await admin.OpenAsync();
        var sql = """
            DO $$ BEGIN
                IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='identity_admin_runtime') THEN
                    CREATE ROLE identity_admin_runtime LOGIN PASSWORD 'admin-test-only';
                END IF;
            END $$;
            SET ROLE identity_deployer;
            """;
        foreach (var name in new[] { "admin.sql", "admin-workspaces.sql" })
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
        return new OperatorHost(source.ConnectionString, db.DeployerConnectionString, readOnly);
    }

    private sealed class OperatorHost(string runtime, string owner, bool readOnly) : WebApplicationFactory<AdminProgram>
    {
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(20);
        internal string Runtime => runtime;
        internal string Owner => owner;

        internal HttpClient Browser() => CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost" + Prefix),
            AllowAutoRedirect = false
        });

        internal Login Credentials() =>
            new("operator", Password, TotpAlgorithm.ComputeCode(_key, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30));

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
            builder.UseSetting("Operators:0:Name", "operator");
            builder.UseSetting("Operators:0:Version", Guid.NewGuid().ToString("D"));
            builder.UseSetting("Operators:0:Secret", TotpAlgorithm.Base32Encode(_key));
            builder.UseSetting("Operators:0:PasswordHash", new PasswordHasher<string>().HashPassword("operator", Password));
            for (var i = 0; i < (readOnly ? 1 : Grants.Length); i++)
            {
                builder.UseSetting("Operators:0:Grants:" + i, Grants[i]);
            }
        }
    }
}
