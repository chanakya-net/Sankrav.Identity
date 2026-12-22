using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Publisher;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ServerDirectoryTests(SharedPostgresFixture fixture)
{
    private static ServerCommand Request(string pin) => new(Guid.NewGuid(), "request", "warehouse", "Logistics",
        "https://warehouse.sankrav.test", "https://inbox.sankrav.test", pin, "");

    private static async Task SubmitAsync(OperatorAdminTests.OperatorHost host, HttpClient browser, ServerCommand input)
    {
        await RegistryAdminPolicyTests.ProveAsync(host, browser, host.Credentials(), "applications.manage",
            input.OperationId, input.Intent());
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsJsonAsync("servers", input)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsJsonAsync("servers", input)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync("servers", input with { Owner = "Other" })).StatusCode);
    }

    [Fact]
    public async Task Directory_RejectsScopeEscalationAndInvalidInputs_WithdrawalDoesNotCreateServer()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        using var browser = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(browser, host.Credentials());
        var request = Request(new string('A', 64));
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("servers", request)).StatusCode);
        foreach (var invalid in new[]
        {
            request with { PublicOrigin = "https://other.com" }, request with { Owner = "  " },
            request with { PublicOrigin = "https://api.sankrav.test:443" }, request with { Workload = "Warehouse" },
            request with { ReceiverOrigin = request.PublicOrigin }, request with { Certificate = "bad" }
        })
        {
            Assert.Equal(HttpStatusCode.UnprocessableEntity, (await browser.PostAsJsonAsync("servers", invalid)).StatusCode);
        }
        await SubmitAsync(host, browser, request);
        await SubmitAsync(host, browser, request with
        {
            Action = "withdraw",
            OperationId = Guid.NewGuid(),
            Version = request.OperationId.ToString("D")
        });
        var index = await browser.GetFromJsonAsync<JsonElement>("servers");
        Assert.Empty(index.GetProperty("servers").EnumerateArray());
        Assert.Equal("withdrawn", index.GetProperty("requests")[0].GetProperty("state").GetString());
        await host.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['retail'] WHERE name='reviewer'");
        using var scoped = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(scoped, host.Credentials() with { Name = "reviewer" });
        Assert.Equal(HttpStatusCode.Forbidden, (await scoped.GetAsync("servers")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await scoped.PostAsJsonAsync("servers", request)).StatusCode);
        await using var connection = new NpgsqlConnection(host.Owner);
        await connection.OpenAsync();
        await using var audit = new NpgsqlCommand("""
            SELECT count(*) FROM admin.audit WHERE action='servers.denied' AND detail='Rejected' AND outcome='denied'
            """, connection);
        // Missing proof, six invalid commands, two changed replays and a scoped operator.
        Assert.Equal(10L, await audit.ExecuteScalarAsync());
    }

    [Fact]
    public async Task OnlyIndependentDirectoryCanApprove_AfterWorkloadProofAndExactAddresses_AndRenewWithoutRebinding()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        using var browser = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(browser, host.Credentials());
        using var key = RSA.Create(2048);
        var csr = new CertificateRequest("CN=warehouse", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(60));
        var request = Request(cert.GetCertHashString(HashAlgorithmName.SHA256));
        await SubmitAsync(host, browser, request);
        var index = await browser.GetFromJsonAsync<JsonElement>("servers");
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var config = PublisherTests.Configuration(folder, index.GetProperty("environment").GetString()!);
            config["Publishing:DirectoryCertificate"] = "authority";
            await using var db = await new PublisherTests(fixture).CreateSutAsync(host.Owner);
            var review = new Authority(db, config, request.OperationId);
            var http = new DefaultHttpContext();
            http.Items["fingerprint"] = request.Certificate;
            http.Connection.ClientCertificate = cert;
            Assert.Equal(401, Status(await ServerReview.ListAsync(http, db, config)));
            await review.CheckProofAsync(http);
            var approvals = await browser.GetFromJsonAsync<JsonElement>("application-setups");
            var selected = Assert.Single(approvals.GetProperty("directory").EnumerateArray());
            Assert.Equal("warehouse", selected.GetProperty("workload").GetString());
            var directory = await browser.GetFromJsonAsync<JsonElement>("servers");
            var version = directory.GetProperty("servers")[0].GetProperty("version").GetString()!;
            var renewal = request with { Action = "renew", Version = version, OperationId = Guid.NewGuid() };
            await SubmitAsync(host, browser, renewal);
            await ServerReview.ObserveAsync(http, db);
            await host.SqlAsync("UPDATE admin.server_request SET certificate_expiry=now()+interval '1 hour' WHERE approved IS NULL");
            await review.VerifyExpiryAsync(renewal.OperationId);
            await host.SqlAsync("UPDATE admin.server_request SET seen_at=NULL WHERE approved IS NULL");
            await ServerReview.ObserveAsync(http, db);
            await review.RenewAsync(renewal.OperationId);
            var result = await browser.GetFromJsonAsync<JsonElement>("servers");
            Assert.NotEqual(version, result.GetProperty("servers")[0].GetProperty("version").GetString());
            var rejected = request with { Workload = "reject", Certificate = new string('D', 64), OperationId = Guid.NewGuid() };
            await SubmitAsync(host, browser, rejected);
            await review.RejectAsync(rejected.OperationId);
            await VerifyRevocationAsync(host, browser, db, config, http);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Fact]
    public async Task SharedPublicAddress_NeedsPublicReceiversSetting()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        using var browser = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(browser, host.Credentials());
        using var key = RSA.Create(2048);
        var csr = new CertificateRequest("CN=warehouse", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(60));
        var request = Request(cert.GetCertHashString(HashAlgorithmName.SHA256));
        await SubmitAsync(host, browser, request);
        var index = await browser.GetFromJsonAsync<JsonElement>("servers");
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var config = PublisherTests.Configuration(folder, index.GetProperty("environment").GetString()!);
            config["Publishing:DirectoryCertificate"] = "authority";
            config["Publishing:ReceiverNetwork"] = "20.207.76.0/24";
            config["Publishing:PublicNetwork"] = "20.207.76.0/24";
            await using var db = await new PublisherTests(fixture).CreateSutAsync(host.Owner);
            var workload = new DefaultHttpContext();
            workload.Items["fingerprint"] = request.Certificate;
            workload.Connection.ClientCertificate = cert;
            await ServerReview.ObserveAsync(workload, db);
            var directory = new DefaultHttpContext();
            directory.Items["fingerprint"] = "authority";
            var network = new SharedAddress("20.207.76.238");
            Assert.Equal(422, Status(await ServerReview.PreviewAsync(directory, request.OperationId, db, config, network)));
            config["Publishing:AllowPublicReceivers"] = "true";
            Assert.Equal(200, Status(await ServerReview.PreviewAsync(directory, request.OperationId, db, config, network)));
            var outside = new SharedAddress("98.70.223.238");
            Assert.Equal(422, Status(await ServerReview.PreviewAsync(directory, request.OperationId, db, config, outside)));
        }
        finally
        {
            folder.Delete(true);
        }
    }

    private static async Task VerifyRevocationAsync(
        OperatorAdminTests.OperatorHost host, HttpClient browser, NpgsqlDataSource db, IConfiguration config, HttpContext workload)
    {
        var result = await browser.GetFromJsonAsync<JsonElement>("servers");
        var version = result.GetProperty("servers")[0].GetProperty("version").GetString()!;
        var request = Request((string)workload.Items["fingerprint"]!) with { Action = "renew", Version = version };
        await SubmitAsync(host, browser, request);
        var directory = new DefaultHttpContext();
        directory.Items["fingerprint"] = "authority";
        var id = request.OperationId;
        var decision = new DirectoryDecision(true, "verified-002", ["192.0.2.1"], ["10.1.0.5"]);
        var network = new Authority(db, config, id);
        await ServerReview.ObserveAsync(workload, db);
        await host.SqlAsync("UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='operator'");
        Assert.Equal(409, Status(await ServerReview.DecideAsync(directory, id, decision, db, config, network)));
        await host.SqlAsync("UPDATE admin.server_request SET requested_at=now()-interval '25 hours' WHERE approved IS NULL");
        Assert.Equal(409, Status(await ServerReview.PreviewAsync(directory, id, db, config, network)));
        Assert.Equal(409, Status(await ServerReview.DecideAsync(directory, id, decision, db, config, network)));
    }

    private static int? Status(IResult result) => Assert.IsType<IStatusCodeHttpResult>(result, exactMatch: false).StatusCode;

    /// <summary>Every host name resolves to one address, as in a single Azure Container Apps environment.</summary>
    private sealed class SharedAddress(string address) : IRegistrationNetworkTransport
    {
        public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct) => Task.FromResult(new[] { IPAddress.Parse(address) });

        public Task<bool> ProbeAsync(Uri uri, IPAddress address, CancellationToken ct) => throw new InvalidOperationException();
    }

    private sealed class Authority(NpgsqlDataSource db, IConfiguration config, Guid id) : IRegistrationNetworkTransport
    {
        private readonly DefaultHttpContext directory = new();
        private readonly DirectoryDecision allow = new(true, "verified-001", ["192.0.2.1"], ["10.1.0.5"]);
        private string external = "192.0.2.1";

        internal async Task CheckProofAsync(HttpContext workload)
        {
            Assert.Equal(401, Status(await ServerReview.DecideAsync(workload, id, allow, db, config, this)));
            directory.Items["fingerprint"] = "authority";
            Assert.Equal(200, Status(await ServerReview.ListAsync(directory, db, config)));
            Assert.Equal(422, Status(await ServerReview.PreviewAsync(directory, id, db, config, this)));
            Assert.Equal(422, Status(await ServerReview.DecideAsync(directory, id, allow, db, config, this)));
            Assert.Equal(204, Status(await Bindings.GetAsync(workload, db, new BindingChanges())));
            Assert.Equal(200, Status(await ServerReview.PreviewAsync(directory, id, db, config, this)));
            external = "127.0.0.1";
            Assert.Equal(422, Status(await ServerReview.DecideAsync(directory, id, allow, db, config, this)));
            external = "192.0.2.2";
            Assert.Equal(409, Status(await ServerReview.DecideAsync(directory, id, allow, db, config, this)));
            external = "192.0.2.1";
            Assert.Equal(200, Status(await ServerReview.DecideAsync(directory, id, allow, db, config, this)));
            Assert.Equal(200, Status(await ServerReview.DecideAsync(directory, id, allow, db, config, this)));
            var changed = allow with { Evidence = "changed" };
            Assert.Equal(409, Status(await ServerReview.DecideAsync(directory, id, changed, db, config, this)));
        }

        internal async Task VerifyExpiryAsync(Guid renewal)
        {
            Assert.Equal(422, Status(await ServerReview.PreviewAsync(directory, renewal, db, config, this)));
            Assert.Equal(422, Status(await ServerReview.DecideAsync(directory, renewal, allow, db, config, this)));
        }

        internal async Task RenewAsync(Guid renewal)
        {
            external = "192.0.2.2";
            var changed = allow with { PublicAddresses = [external] };
            Assert.Equal(422, Status(await ServerReview.PreviewAsync(directory, renewal, db, config, this)));
            Assert.Equal(422, Status(await ServerReview.DecideAsync(directory, renewal, changed, db, config, this)));
            external = "192.0.2.1";
            Assert.Equal(200, Status(await ServerReview.DecideAsync(directory, renewal, allow, db, config, this)));
        }

        internal async Task RejectAsync(Guid reject)
        {
            var deny = new DirectoryDecision(false, "declined-001", [], []);
            Assert.Equal(200, Status(await ServerReview.DecideAsync(directory, reject, deny, db, config, this)));
            Assert.Equal(409, Status(await ServerReview.DecideAsync(directory, reject, allow, db, config, this)));
        }

        public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct) =>
            Task.FromResult(new[] { IPAddress.Parse(host == "inbox.sankrav.test" ? "10.1.0.5" : external) });

        public Task<bool> ProbeAsync(Uri uri, IPAddress address, CancellationToken ct) => throw new InvalidOperationException();
    }
}
