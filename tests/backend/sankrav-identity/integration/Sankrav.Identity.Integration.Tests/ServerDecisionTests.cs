using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Publisher;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ServerDecisionTests(SharedPostgresFixture fixture)
{
    internal sealed class Network : IRegistrationNetworkTransport
    {
        internal string Public { get; set; } = "192.0.2.1";

        internal string Extra { get; set; } = "192.0.2.2";

        public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct)
        {
            var ip = host switch
            {
                "events.sankrav.test" => "10.1.0.5",
                "second.sankrav.test" => Extra,
                _ => Public
            };
            return Task.FromResult(new[] { IPAddress.Parse(ip) });
        }

        public Task<bool> ProbeAsync(Uri uri, IPAddress address, CancellationToken ct) => throw new InvalidOperationException();
    }

    [Theory]
    [InlineData("approve", "approved")]
    [InlineData("renew", "approved")]
    [InlineData("session", "denied")]
    [InlineData("pause", "approved")]
    [InlineData("reject", "declined")]
    [InlineData("dns", "addresses")]
    [InlineData("revoked", "denied")]
    [InlineData("expired", "denied")]
    [InlineData("withdrawn", "conflict")]
    [InlineData("proposer", "conflict")]
    public async Task IndependentApprovalChecksBothActorsAndFreshAddresses(string scenario, string expected)
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        using var proposer = host.Browser();
        using var reviewer = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(proposer, host.Credentials());
        await RegistryAdminPolicyTests.LoginAsync(reviewer, host.Credentials() with { Name = "reviewer" });
        var request = new ServerCommand(Guid.NewGuid(), "request", "test-server", "Example",
            "https://web.sankrav.test", "https://events.sankrav.test", new string('A', 64), "");
        if (scenario == "renew")
        {
            var version = Guid.NewGuid();
            var before = await reviewer.GetFromJsonAsync<JsonElement>("servers");
            await host.SqlAsync($"""
                INSERT INTO identity_workload_directory VALUES ('test-server','Example','{before.GetProperty("environment").GetString()}',
                  ARRAY['https://web.sankrav.test'],'https://events.sankrav.test',ARRAY['10.1.0.5'],ARRAY['192.0.2.1'],
                  '{version:D}','original',now()+interval '1 day',repeat('A',64));
                """);
            request = request with { Action = "renew", Version = version.ToString("D") };
        }
        await RegistryAdminPolicyTests.ProveAsync(host, proposer, host.Credentials(), "applications.manage",
            request.OperationId, request.Intent());
        (await proposer.PostAsJsonAsync("servers", request)).EnsureSuccessStatusCode();
        var index = await reviewer.GetFromJsonAsync<JsonElement>("servers");
        var pending = Assert.Single(index.GetProperty("requests").EnumerateArray());
        Assert.False(pending.GetProperty("mine").GetBoolean());
        Assert.Equal("waiting", pending.GetProperty("check").GetString());
        Assert.Equal(JsonValueKind.Null, pending.GetProperty("checkedAt").ValueKind);
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            await using var db = await new PublisherTests(fixture).CreateSutAsync(host.Owner);
            var network = new Network();
            var config = PublisherTests.Configuration(folder, index.GetProperty("environment").GetString()!);
            using var worker = new ServerReviewWorker(db, config, network, NullLogger<ServerReviewWorker>.Instance);
            if (scenario != "reject")
            {
                await host.SqlAsync("UPDATE admin.server_request SET seen_at=now(),certificate_expiry=now()+interval '30 days'");
                await worker.TickAsync(CancellationToken.None);
                var inventory = await reviewer.GetFromJsonAsync<JsonElement>("servers");
                Assert.Equal("ready", inventory.GetProperty("requests")[0].GetProperty("check").GetString());
            }
            var decision = scenario == "reject"
                ? new ServerVerdict(Guid.NewGuid(), "reject", "review-ref", [], [])
                : new ServerVerdict(Guid.NewGuid(), "approve", "review-ref", ["192.0.2.1"], ["10.1.0.5"]);
            await SubmitAsync(host, proposer, reviewer, request.OperationId, decision);
            await ChangeAsync(host, scenario, network);
            if (scenario == "pause")
            {
                config["Publishing:Enabled"] = "false";
                await worker.TickAsync(CancellationToken.None);
                var paused = await reviewer.GetFromJsonAsync<JsonElement>($"servers/decisions/{decision.OperationId:D}");
                Assert.Equal("pending", paused.GetProperty("status").GetString());
                config["Publishing:Enabled"] = "true";
            }
            await worker.TickAsync(CancellationToken.None);
            await worker.TickAsync(CancellationToken.None);
            await VerifyAsync(host, reviewer, decision, scenario, expected, request.Version);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    private static async Task VerifyAsync(
        OperatorAdminTests.OperatorHost host, HttpClient reviewer, ServerVerdict decision,
        string scenario, string expected, string oldVersion)
    {
        var url = $"servers/decisions/{decision.OperationId:D}";
        if (scenario == "revoked")
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.GetAsync(url)).StatusCode);
            await host.SqlAsync("UPDATE admin.operator_account SET grants=grants||ARRAY['applications.approve'] " +
                "WHERE name='reviewer'");
        }
        if (scenario == "session")
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await reviewer.GetAsync(url)).StatusCode);
            await host.SqlAsync("UPDATE admin.last_factor SET step=step-1");
            await RegistryAdminPolicyTests.LoginAsync(reviewer, host.Credentials() with { Name = "reviewer" });
        }
        var status = await reviewer.GetFromJsonAsync<JsonElement>(url);
        Assert.Equal(expected, status.GetProperty(expected is "approved" or "declined" ? "status" : "error").GetString());
        var applications = await reviewer.GetFromJsonAsync<JsonElement>("application-setups");
        var directory = applications.GetProperty("directory");
        Assert.Equal(expected == "approved" ? 1 : 0, directory.GetArrayLength());
        if (scenario == "renew")
        {
            Assert.NotEqual(oldVersion, directory[0].GetProperty("version").GetString());
        }
        if (scenario == "dns")
        {
            var refreshed = await reviewer.GetFromJsonAsync<JsonElement>("servers");
            var request = refreshed.GetProperty("requests")[0];
            Assert.Equal("192.0.2.2", request.GetProperty("publicAddresses")[0].GetString());
        }
    }

    [Theory]
    [InlineData("rotate", "approved")]
    [InlineData("swap", "addresses")]
    [InlineData("stale", "conflict")]
    [InlineData("inUse", "inUse")]
    [InlineData("lateUse", "inUse")]
    public async Task ServerChangesRequireFreshProofForEachOriginAndPreserveActiveCallbacks(string scenario, string expected)
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        using var proposer = host.Browser();
        using var reviewer = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(proposer, host.Credentials());
        await RegistryAdminPolicyTests.LoginAsync(reviewer, host.Credentials() with { Name = "reviewer" });
        var initial = await proposer.GetFromJsonAsync<JsonElement>("servers");
        var environment = initial.GetProperty("environment").GetString()!;
        var version = Guid.NewGuid();
        await host.SqlAsync($"""
            INSERT INTO identity_workload_directory VALUES ('test-server','Example','{environment}',
              ARRAY['https://web.sankrav.test'],'https://events.sankrav.test',ARRAY['10.1.0.8'],ARRAY['192.0.2.1'],
              '{version:D}','original',now()+interval '1 day',repeat('A',64));
            """);
        var request = new ServerCommand(Guid.NewGuid(), "change", "test-server", "Example",
            "https://web.sankrav.test", "https://events.sankrav.test", new string('C', 64), version.ToString("D"))
        {
            ExtraOrigins = ["https://second.sankrav.test"]
        };
        await SendChangeAsync(host, proposer, request);
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            await using var db = await new PublisherTests(fixture).CreateSutAsync(host.Owner);
            var network = new Network();
            var config = PublisherTests.Configuration(folder, environment);
            using var worker = new ServerReviewWorker(db, config, network, NullLogger<ServerReviewWorker>.Instance);
            await host.SqlAsync("UPDATE admin.server_request SET seen_at=now(),certificate_expiry=now()+interval '30 days'");
            if (scenario == "inUse")
            {
                await AttachProductAsync(host);
            }
            await worker.TickAsync(CancellationToken.None);
            var index = await reviewer.GetFromJsonAsync<JsonElement>("servers");
            var row = index.GetProperty("requests")[0];
            Assert.True(row.GetProperty("change").GetBoolean());
            Assert.Equal("https://second.sankrav.test", row.GetProperty("extraOrigins")[0].GetString());
            if (scenario == "inUse")
            {
                Assert.Equal(expected, row.GetProperty("check").GetString());
                return;
            }

            Assert.Equal("ready", row.GetProperty("check").GetString());
            var decision = new ServerVerdict(Guid.NewGuid(), "approve", "ref-change", ["192.0.2.1", "192.0.2.2"], ["10.1.0.5"])
            {
                OriginIps = ["192.0.2.1", "192.0.2.2"]
            };
            await SubmitAsync(host, proposer, reviewer, request.OperationId, decision);
            await ChangeAfterReviewAsync(host, scenario, network);
            await worker.TickAsync(CancellationToken.None);
            var result = await reviewer.GetFromJsonAsync<JsonElement>($"servers/decisions/{decision.OperationId:D}");
            Assert.Equal(expected, result.GetProperty(expected == "approved" ? "status" : "error").GetString());
            var after = await proposer.GetFromJsonAsync<JsonElement>("servers");
            var server = after.GetProperty("servers")[0];
            Assert.Equal(new string(expected == "approved" ? 'C' : 'A', 64), server.GetProperty("certificate").GetString());
            Assert.Equal(expected == "approved" ? 2 : 1, server.GetProperty("origins").GetArrayLength());
        }
        finally
        {
            folder.Delete(true);
        }
    }

    private static Task AttachProductAsync(OperatorAdminTests.OperatorHost host) =>
        host.SqlAsync("""
            INSERT INTO identity_products(product,event_confirmation,generation,owner,workload,event_endpoint)
            SELECT product,false,1,'Example','test-server','https://events.sankrav.test/events'
            FROM identity_client_registrations WHERE client_id='stub-web'
            """);

    private static async Task SendChangeAsync(OperatorAdminTests.OperatorHost host, HttpClient proposer, ServerCommand request)
    {
        await RegistryAdminPolicyTests.ProveAsync(host, proposer, host.Credentials(), "applications.manage",
            request.OperationId, request.Intent());
        var duplicate = request with { ExtraOrigins = [request.PublicOrigin] };
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await proposer.PostAsJsonAsync("servers", duplicate)).StatusCode);
        var tampered = request with { ExtraOrigins = ["https://altered.sankrav.test"] };
        Assert.Equal(HttpStatusCode.Forbidden, (await proposer.PostAsJsonAsync("servers", tampered)).StatusCode);
        (await proposer.PostAsJsonAsync("servers", request)).EnsureSuccessStatusCode();
    }

    private static async Task ChangeAfterReviewAsync(OperatorAdminTests.OperatorHost host, string scenario, Network network)
    {
        if (scenario == "swap")
        {
            (network.Public, network.Extra) = (network.Extra, network.Public);
        }
        if (scenario == "stale")
        {
            await host.SqlAsync("UPDATE identity_workload_directory SET version=gen_random_uuid()");
        }
        if (scenario == "lateUse")
        {
            await AttachProductAsync(host);
        }
    }

    [Fact]
    public async Task ScopedReviewerCannotSubmitOrReadServerDecisions()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        await host.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['retail'] WHERE name='reviewer'");
        using var browser = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(browser, host.Credentials() with { Name = "reviewer" });
        var verdict = new ServerVerdict(Guid.NewGuid(), "reject", "example-review", [], []);
        var response = await browser.PostAsJsonAsync($"servers/{Guid.NewGuid():D}/decision", verdict);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.GetAsync($"servers/decisions/{verdict.OperationId:D}")).StatusCode);
    }

    private static async Task SubmitAsync(
        OperatorAdminTests.OperatorHost host, HttpClient proposer, HttpClient reviewer, Guid request, ServerVerdict decision)
    {
        var url = $"servers/{request:D}/decision";
        var own = decision with { OperationId = Guid.NewGuid() };
        await RegistryAdminPolicyTests.ProveAsync(host, proposer, host.Credentials(), "applications.approve",
            own.OperationId, own.Intent(request));
        Assert.Equal(HttpStatusCode.Forbidden, (await proposer.PostAsJsonAsync(url, own)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.PostAsJsonAsync(url, decision)).StatusCode);
        await RegistryAdminPolicyTests.ProveAsync(host, reviewer, host.Credentials() with { Name = "reviewer" },
            "applications.approve", decision.OperationId, decision.Intent(request));
        var changed = decision with { Evidence = "other-ref" };
        Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.PostAsJsonAsync(url, changed)).StatusCode);
        (await reviewer.PostAsJsonAsync(url, decision)).EnsureSuccessStatusCode();
        (await reviewer.PostAsJsonAsync(url, decision)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await reviewer.PostAsJsonAsync(url, changed)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await proposer.GetAsync($"servers/decisions/{decision.OperationId:D}")).StatusCode);
    }

    private static async Task ChangeAsync(OperatorAdminTests.OperatorHost host, string scenario, Network network)
    {
        switch (scenario)
        {
            case "dns":
                network.Public = "192.0.2.2";
                break;
            case "revoked":
                await host.SqlAsync("UPDATE admin.operator_account SET grants=array_remove(grants,'applications.approve') " +
                    "WHERE name='reviewer'");
                break;
            case "session":
                await host.SqlAsync("UPDATE admin.session SET revoked=now() WHERE operator_name='reviewer'");
                break;
            case "expired":
                await host.SqlAsync("UPDATE admin.operator_proof SET expires=now() WHERE grant_name='applications.approve'");
                break;
            case "withdrawn":
                await host.SqlAsync("UPDATE admin.server_request SET withdrawn_at=now()");
                break;
            case "proposer":
                await host.SqlAsync("UPDATE admin.operator_account SET grants=array_remove(grants,'applications.manage') " +
                    "WHERE name='operator'");
                break;
        }
    }
}
