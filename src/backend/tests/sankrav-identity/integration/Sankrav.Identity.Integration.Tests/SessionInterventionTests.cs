using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Npgsql;
using Sankrav.Identity.Admin;
using static Sankrav.Identity.Integration.Tests.OperatorAdminTests;
using static Sankrav.Identity.Integration.Tests.Stage6StatusAndSignalsIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class SessionInterventionTests(SharedPostgresFixture fixture)
{
    private static readonly Guid Alice = Guid.Parse("20000000-0000-0000-0000-000000000001");
    private static readonly string Root = $"users/{Alice}/sessions";
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private const string Sid = "hidden-provider-session-shared";

    [Fact]
    public async Task SharedBrowserEndsOnceAcrossProductsWhilePhoneAndRevisionSurvive()
    {
        await using var app = await CreateSutAsync();
        using var browser = await SignInAsync(app);
        var page = await browser.GetFromJsonAsync<JsonElement>(Root);
        Assert.DoesNotContain(Sid, page.GetRawText(), StringComparison.Ordinal);
        var target = page.GetProperty("items").EnumerateArray().Single(x => x.GetProperty("clients").GetArrayLength() == 3);
        var path = Root + "/" + target.GetProperty("sessionRef").GetString();
        var input = await ReviewAsync(app, browser, path);
        await app.SqlAsync("UPDATE identity_provider_sessions SET last_seen_at_utc=now()");
        var result = await browser.PostAsJsonAsync(path + "/revoke", input);
        result.EnsureSuccessStatusCode();
        var receipt = await result.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("revoked", receipt.GetProperty("outcome").GetString());
        Assert.Equal(1, receipt.GetProperty("remaining").GetInt32());
        Assert.Equal(2, receipt.GetProperty("products").GetArrayLength());
        (await browser.PostAsJsonAsync(path + "/revoke", input)).EnsureSuccessStatusCode();
        (await browser.GetAsync("session-receipts/" + input.OperationId)).EnsureSuccessStatusCode();
        var conflict = await browser.PostAsJsonAsync(path + "/revoke", input with { Reason = "customer_request" });
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        var ended = await browser.GetFromJsonAsync<JsonElement>(Root + "?state=ended");
        Assert.Single(ended.GetProperty("items").EnumerateArray());
        await using var db = new NpgsqlConnection(app.Owner);
        await db.OpenAsync();
        await using var cmd = db.CreateCommand();
        cmd.CommandText = """
            SELECT (SELECT count(*) FROM identity_session_tombstones WHERE session_id=$1)=1
              AND (SELECT count(*) FROM identity_session_client_bindings WHERE revoked_at_utc IS NOT NULL AND session_id=$1)=3
              AND (SELECT count(*) FROM identity_event_outbox WHERE logout_sid=$1 AND origin_product IS NULL
                    AND logout_scope='session' AND priority=1)=2
              AND (SELECT count(*) FROM identity_provider_sessions WHERE session_id='phone' AND revoked_at_utc IS NULL)=1
              AND (SELECT security_revision=1 AND "Status"='active' FROM "AspNetUsers" WHERE "Id"=$2)
              AND (SELECT count(*) FROM admin.audit WHERE action='sessions.revoke')=1
            """;
        cmd.Parameters.AddWithValue(Sid);
        cmd.Parameters.AddWithValue(Alice);
        Assert.True((bool)(await cmd.ExecuteScalarAsync())!);
    }

    [Fact]
    public async Task WrongSubjectMissingProofAndChangedImpactCannotMutate()
    {
        await using var app = await CreateSutAsync();
        using var browser = await SignInAsync(app);
        var page = await browser.GetFromJsonAsync<JsonElement>(Root);
        var reference = page.GetProperty("items")[0].GetProperty("sessionRef").GetString();
        var path = Root + "/" + reference;
        var input = new SessionReview(Guid.NewGuid(), "reported_lost_device");
        var wrong = await browser.PostAsJsonAsync($"users/{Guid.NewGuid()}/sessions/{reference}/review", input);
        Assert.Equal(HttpStatusCode.NotFound, wrong.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(Root + "?cursor=bogus")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsJsonAsync(path + "/review", input with { Reason = "" })).StatusCode);
        var decision = await ReviewAsync(app, browser, path);
        await SeedSessionAndBindingAsync(app.Owner, new(Alice, Sid, "new-client", "garage", 1));
        await SeedSessionAndBindingAsync(app.Owner, new(Alice, "phone", "new-client", "garage", 1));
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync(path + "/revoke", decision)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("session-receipts/" + decision.OperationId)).StatusCode);
    }

    [Fact]
    public async Task AuditFailureRollsBackProofAndAllEffectsBeforeExactRetry()
    {
        await using var app = await CreateSutAsync();
        using var browser = await SignInAsync(app);
        var page = await browser.GetFromJsonAsync<JsonElement>(Root);
        var path = Root + "/" + page.GetProperty("items")[0].GetProperty("sessionRef").GetString();
        var decision = await ReviewAsync(app, browser, path);
        await app.SqlAsync("ALTER TABLE admin.audit ADD CONSTRAINT reject_revoke CHECK(action <> 'sessions.revoke')");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await browser.PostAsJsonAsync(path + "/revoke", decision)).StatusCode);
        await app.SqlAsync("ALTER TABLE admin.audit DROP CONSTRAINT reject_revoke");
        var active = await browser.GetFromJsonAsync<JsonElement>(Root);
        Assert.Equal(2, active.GetProperty("items").GetArrayLength());
        (await browser.PostAsJsonAsync(path + "/revoke", decision)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ProductScopeHidesSharedSessionAndUnboundSessionProducesNoOutboxRows()
    {
        await using var app = await CreateSutAsync();
        await app.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['retail']");
        using var browser = await SignInAsync(app);
        var page = await browser.GetFromJsonAsync<JsonElement>(Root);
        Assert.Single(page.GetProperty("items").EnumerateArray());
        Assert.DoesNotContain("garage", page.GetRawText(), StringComparison.Ordinal);
        await app.SqlAsync("""
            UPDATE admin.operator_account SET product_scopes=ARRAY['*'],version=gen_random_uuid();
            DELETE FROM identity_session_client_bindings WHERE session_id='phone';
            UPDATE admin.last_factor SET step=step-1;
            """);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync(Root)).StatusCode);
        using var global = await SignInAsync(app);
        page = await global.GetFromJsonAsync<JsonElement>(Root);
        var target = page.GetProperty("items").EnumerateArray().Single(x => x.GetProperty("clients").GetArrayLength() == 0);
        var path = Root + "/" + target.GetProperty("sessionRef").GetString();
        var input = await ReviewAsync(app, global, path);
        var response = await global.PostAsJsonAsync(path + "/revoke", input);
        response.EnsureSuccessStatusCode();
        var receipt = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Empty(receipt.GetProperty("products").EnumerateArray());
    }

    private async Task<OperatorHost> CreateSutAsync()
    {
        var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedSessionAndBindingAsync(app.Owner, new(Alice, Sid, "retail-web-local", "retail", 1));
        await SeedSessionAndBindingAsync(app.Owner, new(Alice, Sid, "second-retail", "retail", 1));
        await SeedSessionAndBindingAsync(app.Owner, new(Alice, Sid, "garage-web-local", "garage", 1));
        await SeedSessionAndBindingAsync(app.Owner, new(Alice, "phone", "retail-web-local", "retail", 1));
        return app;
    }

    private static async Task<HttpClient> SignInAsync(OperatorHost app)
    {
        var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        return browser;
    }

    private static async Task<SessionDecision> ReviewAsync(OperatorHost app, HttpClient browser, string path)
    {
        var request = new SessionReview(Guid.NewGuid(), "reported_lost_device");
        var result = await browser.PostAsJsonAsync(path + "/review", request);
        result.EnsureSuccessStatusCode();
        var review = await result.Content.ReadFromJsonAsync<JsonElement>();
        var version = review.GetProperty("view").Deserialize<SessionView>(Web)!.Version;
        var decision = new SessionDecision(request.OperationId, request.Reason, version, review.GetProperty("reviewRef").GetString()!);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync(path + "/revoke", decision)).StatusCode);
        await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='operator'");
        var login = app.Credentials();
        var proof = await browser.PostAsJsonAsync("session/step-up", new
        {
            login.Password,
            login.Code,
            grant = "sessions.revoke",
            request.OperationId,
            intent = review.GetProperty("intent").GetString()
        });
        proof.EnsureSuccessStatusCode();
        SetToken(browser, (await proof.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrf").GetString()!);
        return decision;
    }
}
