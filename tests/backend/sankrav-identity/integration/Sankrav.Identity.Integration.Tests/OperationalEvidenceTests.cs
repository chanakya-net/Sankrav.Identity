using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Contracts;
using static Sankrav.Identity.Integration.Tests.OperatorAdminTests;
using static Sankrav.Identity.Integration.Tests.Stage6StatusAndSignalsIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OperationalEvidenceTests(SharedPostgresFixture fixture)
{
    private const string Endpoint = "/api/v2/event-applications";
    private const string Events = """
        INSERT INTO identity_event_outbox(id,product,stream_position,actor,event_type,occurred_at_utc,payload_version,
            payload_json,priority,status,attempts,next_attempt_at_utc,event_delivered_at_utc,delivered_at_utc)
        SELECT gen_random_uuid(),'retail',n,'20000000-0000-0000-0000-000000000001','ProfileChanged',now()-interval '5 minutes',
            1,'{}',10,'delivered',1,now(),now()-interval '1 minute',now()
        FROM generate_series(1,501) n
        """;

    [Fact]
    public async Task AuditFiltersFreezeRangeAndExportsRecheckCurrentScope()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        await app.SqlAsync("""
            INSERT INTO admin.audit(operator_name,action,detail,outcome)
            SELECT '=FORMULA','disable','private-free-text','recorded' FROM generate_series(1,211)
            """);
        var history = await browser.GetStringAsync("audit");
        Assert.DoesNotContain("private-free-text", history, StringComparison.Ordinal);
        Assert.Contains("next", history, StringComparison.Ordinal);
        var now = DateTimeOffset.UtcNow;
        var filter = new AuditFilter(now.AddHours(-1), now.AddHours(1), "=FORMULA", "disable", "recorded");
        var input = new AuditRequest(filter, Reason: "compliance");
        var first = await browser.PostAsJsonAsync("audit/search", input);
        first.EnsureSuccessStatusCode();
        var page = await first.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(50, page.GetProperty("items").GetArrayLength());
        var next = page.GetProperty("next").GetInt64();
        var second = await browser.PostAsJsonAsync("audit/search", input with { Before = next });
        var items = (await second.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("items");
        Assert.All(items.EnumerateArray(), row => Assert.True(row.GetProperty("position").GetInt64() < next));
        var invalid = input with { Filter = filter with { Until = now.AddDays(40) } };
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsJsonAsync("audit/search", invalid)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsJsonAsync("audit/exports", invalid)).StatusCode);
        var exported = await browser.PostAsJsonAsync("audit/exports", input);
        exported.EnsureSuccessStatusCode();
        var id = (await exported.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        await app.SqlAsync("""
            INSERT INTO admin.audit(operator_name,action,detail,outcome) VALUES ('=FORMULA','disable','new','recorded')
            """);
        var csv = await browser.GetStringAsync("audit/exports/" + id);
        Assert.DoesNotContain("private-free-text", csv, StringComparison.Ordinal);
        Assert.Equal(211, csv.Split("\"'=FORMULA\"", StringSplitOptions.None).Length - 1);
        await app.SqlAsync("UPDATE admin.audit_export SET expires=now()-interval '1 second'");
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("audit/exports/" + id)).StatusCode);
        await app.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['garage']");
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("audit/search", input)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("audit/exports", input)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.GetAsync("audit")).StatusCode);
    }

    [Fact]
    public async Task DeliveryHistorySeparatesDurableReceiptsFromApplicationAndCountsReplayCandidates()
    {
        await using var app = await CreateSutAsync();
        await app.SqlAsync(Events);
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var health = await browser.GetFromJsonAsync<JsonElement>("operations/summary");
        Assert.Equal("PostgreSQL", health.GetProperty("source").GetString());
        var first = await browser.PostAsJsonAsync("events/history", new HistoryRequest("retail"));
        first.EnsureSuccessStatusCode();
        var page = await first.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(452, page.GetProperty("next").GetInt64());
        var last = await browser.PostAsJsonAsync("events/history", new HistoryRequest("retail", 3));
        var rows = (await last.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("items");
        Assert.Equal(2, rows.GetArrayLength());
        Assert.Equal(JsonValueKind.Null, rows[0].GetProperty("applied").ValueKind);
        Assert.Equal(JsonValueKind.String, rows[0].GetProperty("received").ValueKind);
        var preview = new ReplayReview("retail", 1, 500);
        var ok = await browser.PostAsJsonAsync("events/replay-review", preview);
        Assert.True((await ok.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("complete").GetBoolean());
        var oversized = await browser.PostAsJsonAsync("events/replay-review", preview with { To = 501 });
        Assert.Equal(HttpStatusCode.BadRequest, oversized.StatusCode);
        await app.SqlAsync("UPDATE identity_event_outbox SET status='pending' WHERE stream_position=42");
        var gap = await browser.PostAsJsonAsync("events/replay-review", preview);
        Assert.False((await gap.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("complete").GetBoolean());
        await app.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['garage']");
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.GetAsync("operations/summary")).StatusCode);
        var foreign = await browser.PostAsJsonAsync("events/history", new HistoryRequest("retail"));
        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
    }

    [Fact]
    public async Task ApplicationReceiptsRequireNegotiationOriginalDeliveryAndExactReplay()
    {
        var temp = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(temp.FullName, "test.json");
            var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: path);
            await using var host = new IdentityHostFactory(db.HostRuntimeConnectionString, path,
                db.LatestMigrationId, new QueryCountInterceptor());
            await using var app = host.WithWebHostBuilder(b => b.UseSetting("SessionsEvents:ApplicationReceivers:0", "retail"));
            using var client = app.CreateClient();
            var creds = app.Services.GetRequiredService<IServiceCredentialProvider>();
            var retail = (await creds.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "retail", default)).Value;
            var garage = (await creds.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "garage", default)).Value;
            await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = Events;
            await cmd.ExecuteNonQueryAsync();
            cmd.CommandText = "SELECT id FROM identity_event_outbox WHERE stream_position=43 AND product='retail'";
            var id = (Guid)(await cmd.ExecuteScalarAsync())!;
            var receipt = new ApplicationReceipt(Guid.NewGuid(), id, 43, DateTimeOffset.UtcNow.AddSeconds(40), "applied");
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            var body = JsonSerializer.Serialize(receipt, options);
            var future = JsonSerializer.Serialize(receipt with { AppliedAt = DateTimeOffset.UtcNow.AddMinutes(2) }, options);
            Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, Endpoint, future, retail)).StatusCode);
            var early = JsonSerializer.Serialize(receipt with { AppliedAt = DateTimeOffset.UtcNow.AddMinutes(-8) }, options);
            Assert.Equal(HttpStatusCode.Conflict, (await PostJsonAsync(client, Endpoint, early, retail)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(client, Endpoint, body, garage)).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, Endpoint, "{}", retail)).StatusCode);
            var invalid = JsonSerializer.Serialize(receipt with { Outcome = "received" }, options);
            Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, Endpoint, invalid, retail)).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await PostJsonAsync(client, Endpoint, body, retail)).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await PostJsonAsync(client, Endpoint, body, retail)).StatusCode);
            var conflict = JsonSerializer.Serialize(receipt with { ReceiptId = Guid.NewGuid() }, options);
            Assert.Equal(HttpStatusCode.Conflict, (await PostJsonAsync(client, Endpoint, conflict, retail)).StatusCode);
            cmd.CommandText = "SELECT count(*) FROM identity_event_applications WHERE product='retail'";
            Assert.Equal(1L, await cmd.ExecuteScalarAsync());
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task ObservationsRejectStaleMalformedAndWrongEnvironmentSamples()
    {
        var file = Path.GetTempFileName();
        try
        {
            var clock = TimeProvider.System;
            var sample = new ServiceObservations("Local", clock.GetUtcNow(), 60, 1, null, 2, 5, 3, 7, 12, 0, true, true, null);
            await File.WriteAllTextAsync(file, JsonSerializer.Serialize(sample));
            Assert.Equal(sample, await ServiceObservations.ReadAsync(file, "Local", clock, default));
            Assert.Null(await ServiceObservations.ReadAsync(file, "Production", clock, default));
            await File.WriteAllTextAsync(file, JsonSerializer.Serialize(sample with { Observed = sample.Observed.AddMinutes(-2) }));
            Assert.Null(await ServiceObservations.ReadAsync(file, "Local", clock, default));
            await File.WriteAllTextAsync(file, "{}");
            Assert.Null(await ServiceObservations.ReadAsync(file, "Local", clock, default));
            await File.WriteAllTextAsync(file, "");
            Assert.Null(await ServiceObservations.ReadAsync(file, "Local", clock, default));
        }
        finally
        {
            File.Delete(file);
        }
    }

    private Task<OperatorHost> CreateSutAsync() => new OperatorAdminTests(fixture).CreateSutAsync();
}
