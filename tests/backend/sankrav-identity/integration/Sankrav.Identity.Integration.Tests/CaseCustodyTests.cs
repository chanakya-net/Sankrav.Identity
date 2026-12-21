using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Sankrav.Identity.Admin;
using static Sankrav.Identity.Integration.Tests.OperatorAdminTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class CaseCustodyTests(SharedPostgresFixture fixture)
{
    private static readonly Guid Account = Guid.Parse("20000000-0000-0000-0000-000000000001");
    private static readonly Guid Contact = Guid.Parse("20000000-0000-0000-0000-000000000099");

    [Fact]
    public async Task DeletionReviewPublishesDependenciesAndRequiresSeparateEvidenceAndVerifiedDelivery()
    {
        await using var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await using var app = await CreateSutAsync(host);
        using var operatorBrowser = await BrowserAsync(app, host, "operator");
        using var custodian = await BrowserAsync(app, host, "custodian");
        using var reviewer = await BrowserAsync(app, host, "reviewer");
        var start = new CustodyChange(Guid.NewGuid(), 1, "closure", "EXT-123");
        var path = $"users/{Account:D}/deletion-review";
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorBrowser.PostAsJsonAsync(path, start)).StatusCode);
        await ProveAsync(host, operatorBrowser, "users.close", start.OperationId, start.Intent(Account));
        var result = await operatorBrowser.PostAsJsonAsync(path, start);
        result.EnsureSuccessStatusCode();
        var id = (await result.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.OK, (await operatorBrowser.PostAsJsonAsync(path, start)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await operatorBrowser.PostAsJsonAsync(path, start with { Reference = "other" })).StatusCode);
        var detail = await operatorBrowser.GetFromJsonAsync<JsonElement>($"cases/{id:D}");
        Assert.Equal("retail", Assert.Single(detail.GetProperty("dependencies").EnumerateArray()).GetProperty("product").GetString());
        var retention = new CustodyChange(Guid.NewGuid(), 1, "retention", Guid.NewGuid().ToString("D"));
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorBrowser.PostAsJsonAsync($"cases/{id:D}/attest", retention)).StatusCode);
        await AssertAttestAsync(host, custodian, id, retention);
        var own = await custodian.GetFromJsonAsync<JsonElement>($"cases/{id:D}");
        Assert.Equal(retention.Reference, own.GetProperty("evidence")[0].GetProperty("reference").GetString());
        var masked = await reviewer.GetFromJsonAsync<JsonElement>($"cases/{id:D}");
        Assert.Equal(JsonValueKind.Null, masked.GetProperty("evidence")[0].GetProperty("reference").ValueKind);
        await host.SqlAsync("UPDATE identity_case_dependencies SET status='Ready'");
        await ChangeAsync(host, operatorBrowser, id, "claim", 1);
        await ChangeAsync(host, operatorBrowser, id, "proposals", 2);
        await ChangeAsync(host, reviewer, id, "decisions", 3);
        var authorization = retention with { OperationId = Guid.NewGuid(), Version = 4, Action = "authorize" };
        await AssertAttestAsync(host, custodian, id, authorization, HttpStatusCode.Conflict);
        var notice = new CustodyChange(Guid.NewGuid(), 4, "failed", Guid.NewGuid().ToString("D"), Contact);
        await AssertAttestAsync(host, custodian, id, notice);
        var delivered = notice with { OperationId = Guid.NewGuid(), Action = "delivered" };
        await AssertAttestAsync(host, custodian, id, delivered, HttpStatusCode.Conflict);
        await AssertAttestAsync(host, custodian, id,
            delivered with { OperationId = Guid.NewGuid(), Reference = Guid.NewGuid().ToString("D") });
        await AssertAttestAsync(host, custodian, id, authorization with { OperationId = Guid.NewGuid() });
        var final = await custodian.GetFromJsonAsync<JsonElement>($"cases/{id:D}");
        Assert.Equal(2, final.GetProperty("notices")[0].GetProperty("attempts").GetInt32());
        Assert.True(final.GetProperty("authorizedUntil").GetDateTimeOffset() > DateTimeOffset.UtcNow.AddHours(47));
        Assert.Equal("approved", final.GetProperty("state").GetString());
    }

    [Fact]
    public async Task CustodianCannotTakeBothSidesOfReviewOrChangeStaleRecord()
    {
        await using var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await using var app = await CreateSutAsync(host);
        using var browser = await BrowserAsync(app, host, "custodian");
        var id = Guid.NewGuid();
        await host.SqlAsync($"""
            INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
            VALUES ('{id:D}','{Account:D}','lost_factor','pending',1,now(),now());
            """);
        var change = new CustodyChange(Guid.NewGuid(), 1, "identity", Guid.NewGuid().ToString("D"));
        var url = $"cases/{id:D}/attest";
        Assert.Equal(HttpStatusCode.BadRequest,
            (await browser.PostAsJsonAsync(url, change with { Reference = "private" })).StatusCode);
        await AssertAttestAsync(host, browser, id, change);
        await ChangeAsync(host, browser, id, "decisions", 1, HttpStatusCode.Forbidden);
        await ChangeAsync(host, browser, id, "claim", 1);
        await ChangeAsync(host, browser, id, "proposals", 2, HttpStatusCode.Forbidden);
        var stale = change with { OperationId = Guid.NewGuid(), Reference = Guid.NewGuid().ToString("D") };
        await AssertAttestAsync(host, browser, id, stale, HttpStatusCode.Conflict);
        await AssertAttestAsync(host, browser, id, stale with { Version = 2, OperationId = Guid.NewGuid() }, HttpStatusCode.Conflict);
    }

    private static async Task ChangeAsync(
        OperatorHost host, HttpClient client, Guid id, string action, long version,
        HttpStatusCode expected = HttpStatusCode.OK)
    {
        var grant = action switch { "decisions" => "cases.decide", "proposals" => "cases.propose", _ => "cases.claim" };
        var change = new CaseChange(version, Guid.NewGuid(), "Reviewed ticket", "approve");
        await RegistryAdminPolicyTests.ProveAsync(host, client, host.Credentials(), grant,
            change.OperationId, $"case:{id:D}:{action}:{version}:Reviewed ticket:approve");
        Assert.Equal(expected, (await client.PostAsJsonAsync($"cases/{id:D}/{action}", change)).StatusCode);
    }

    private static async Task AssertAttestAsync(
        OperatorHost host, HttpClient client, Guid id, CustodyChange change, HttpStatusCode expected = HttpStatusCode.OK)
    {
        await RegistryAdminPolicyTests.ProveAsync(host, client, host.Credentials() with { Name = "custodian" },
            "cases.attest", change.OperationId, change.Intent(id));
        var path = $"cases/{id:D}/attest";
        var result = await client.PostAsJsonAsync(path, change);
        Assert.Equal(expected, result.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            Assert.Equal(expected, (await client.PostAsJsonAsync(path, change)).StatusCode);
        }
    }

    private async Task<WebApplicationFactory<AdminProgram>> CreateSutAsync(OperatorHost host)
    {
        var cs = new NpgsqlConnectionStringBuilder(fixture.AdminConnectionString)
        {
            Database = new NpgsqlConnectionStringBuilder(host.Owner).Database
        };
        await using var admin = new NpgsqlConnection(cs.ConnectionString);
        await admin.OpenAsync();
        var sql = """
            DO $$ BEGIN
              IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='identity_case_custody') THEN
                CREATE ROLE identity_case_custody LOGIN PASSWORD 'custody-test-only';
              END IF;
            END $$;
            SET ROLE identity_deployer;
            UPDATE admin.operator_account SET grants=grants||ARRAY['cases.read','cases.claim','cases.propose','cases.decide'];
            WITH team AS (
                INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
                SELECT gen_random_uuid(),n,gen_random_uuid(),'active',
                  CASE WHEN n='custodian' THEN grants||ARRAY['cases.attest'] ELSE grants END,ARRAY['*']
                FROM admin.operator_account CROSS JOIN unnest(ARRAY['reviewer','custodian']) AS n WHERE name='operator'
                RETURNING id)
            INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret)
            SELECT t.id,f.password_hash,f.totp_secret FROM team t CROSS JOIN admin.operator_factor f;
            """ + await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "scripts/db/case-custody.sql"));
        await using var command = new NpgsqlCommand(sql, admin);
        await command.ExecuteNonQueryAsync();
        cs.Username = "identity_case_custody";
        cs.Password = "custody-test-only";
        return host.WithWebHostBuilder(builder => builder.UseSetting("ConnectionStrings:CaseCustodyDb", cs.ConnectionString));
    }

    private static async Task<HttpClient> BrowserAsync(WebApplicationFactory<AdminProgram> app, OperatorHost host, string name)
    {
        var client = app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost/admin/v1/") });
        await RegistryAdminPolicyTests.LoginAsync(client, host.Credentials() with { Name = name });
        return client;
    }
}
