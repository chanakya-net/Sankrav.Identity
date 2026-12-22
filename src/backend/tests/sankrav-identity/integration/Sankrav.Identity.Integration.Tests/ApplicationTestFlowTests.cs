using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ApplicationTestFlowTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Client = "garage-web-local";
    private const string Callback = "https://garage.sankrav.test/api/identity/callback";
    private const string Email = "customer@sankrav.test";
    private const string Password = "synthetic oidc phrase";
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;

    [Fact]
    public async Task TestAccount_SignsInOnce_ClosesAndPasses_WhileOtherPeopleStayOut()
    {
        await using var sut = await CreateSutAsync();
        using var http = sut.Host.CreateClient();
        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            sut.Database, http, Path.Combine(_temp, "worker.json"));
        await sut.CheckCustomerIsRefusedAsync();

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(sut.Host);
        await sut.StartAsync(browser);
        using var repeated = await browser.GetAsync(sut.Link);
        Assert.Equal(HttpStatusCode.NotFound, repeated.StatusCode);
        Assert.Equal(HttpStatusCode.OK, await sut.RedeemAsync(browser));
        using var elsewhere = await browser.GetAsync(Authorize("retail-web-local", "https://retail.sankrav.test/api/identity/callback"));
        Assert.DoesNotContain("code=", elsewhere.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        await sut.AdvanceAsync();
        Assert.Equal("signed_in", await sut.ProgressAsync());
        await sut.ReportAsync(success: true);
        await sut.AdvanceAsync();
        Assert.Equal("signed_in,reported,linked,closed", await sut.ProgressAsync());
        using var refused = await browser.GetAsync(Authorize(Client, Callback));
        Assert.DoesNotContain("code=", refused.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        Assert.True(await worker.Processor.ProcessBatchAsync(default) > 0);
        Assert.Contains(worker.Garage.Envelopes, e => e.Events.Any(x => x.Type == "AccountClosed"));
        await sut.AdvanceAsync();
        Assert.Equal("signed_in,reported,linked,closed,delivered,passed", await sut.ProgressAsync());
        Assert.Equal("closed", await sut.AccountStatusAsync());
    }

    [Fact]
    public async Task FailedReport_ClosesTheAccountAndFailsTheTest()
    {
        await using var sut = await CreateSutAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(sut.Host);
        await sut.StartAsync(browser);
        await sut.ReportAsync(success: false);
        await sut.AdvanceAsync();

        Assert.Equal("The application reported that the test sign-in failed.", await sut.ReadAsync(
            "SELECT failure FROM identity_application_tests WHERE NOT passed"));
        Assert.Equal("closed", await sut.AccountStatusAsync());
    }

    [Fact]
    public async Task ExpiredTest_AcceptsNeitherItsLinkNorAnIssuedCode()
    {
        await using var sut = await CreateSutAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(sut.Host);
        await sut.StartAsync(browser);
        var status = await sut.RedeemAsync(browser, "UPDATE identity_application_tests SET expires_at=now()-interval '1 second'");
        Assert.Equal(HttpStatusCode.BadRequest, status);
        await sut.AdvanceAsync();
        Assert.Equal("closed", await sut.AccountStatusAsync());

        await using var unused = await CreateSutAsync();
        await unused.RunAsync("UPDATE identity_application_tests SET expires_at=now()");
        using var link = await browser.GetAsync(unused.Link);
        Assert.Equal(HttpStatusCode.NotFound, link.StatusCode);
        await unused.AdvanceAsync();
        Assert.Equal("The test link was not used in time.", await unused.ReadAsync("SELECT failure FROM identity_application_tests"));
    }

    [Fact]
    public async Task LiveApplication_StaysOpenForCustomersDuringTheTest()
    {
        await using var sut = await CreateSutAsync();
        await sut.RunAsync($"UPDATE identity_client_registrations SET admission_testing=false WHERE client_id='{Client}'");
        using var customer = await sut.SignInCustomerAsync();
        using var allowed = await customer.GetAsync(Authorize(Client, Callback));
        Assert.StartsWith("/Account/", allowed.Headers.Location?.OriginalString, StringComparison.Ordinal);
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(sut.Host);
        await sut.StartAsync(browser);
        Assert.Equal(HttpStatusCode.OK, await sut.RedeemAsync(browser));
    }

    private static string Authorize(string client, string callback, PkceChallenge? pkce = null) =>
        StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            client, callback, "openid profile email", "state", "nonce", (pkce ?? StubOidcClient.CreatePkce()).Challenge,
            ExtraQuery: "required_verified_email=true&acr_values=mfa&require_mfa=true&max_age=0&prompt=login"));

    private async Task<TestStack> CreateSutAsync()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(
            seedFixtures: true, hostSecretsPath: secrets, workerSecretsPath: Path.Combine(_temp, "worker.json"));
        var stack = new TestStack(db, secrets);
        await stack.SeedAsync();
        return stack;
    }

    public void Dispose() => Directory.Delete(_temp, true);

    private sealed class TestStack(ProvisionedDatabase database, string secrets) : IAsyncDisposable
    {
        private readonly NpgsqlDataSource _owner = NpgsqlDataSource.Create(database.DeployerConnectionString);
        internal IdentityHostFactory Host { get; } = new(
            database.HostRuntimeConnectionString, secrets, database.LatestMigrationId, new QueryCountInterceptor());
        private readonly string _ticket = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

        internal ProvisionedDatabase Database => database;
        internal string Link => "/Account/ApplicationTest?ticket=" + _ticket;

        internal Task SeedAsync() => RunAsync($$"""
            INSERT INTO identity_workload_directory(workload,owner,environment,public_origins,receiver_origin,approved_addresses,
              public_addresses,version,evidence,expires_at,certificate)
            VALUES ('garage-server','team','test',ARRAY['https://garage.sankrav.test'],'https://garage-receiver.sankrav.test',
              ARRAY['10.0.0.1'],ARRAY['192.0.2.1'],gen_random_uuid(),'proof',now()+interval '1 day','certificate');
            WITH draft AS (
              INSERT INTO identity_registration_drafts(id,client_id,product,base_revision,candidate,proposer,reason,recorded_at,state)
              VALUES (gen_random_uuid(),'{{Client}}','garage',0,'{}',gen_random_uuid(),'test',now(),'applying') RETURNING id
            ), binding AS (
              INSERT INTO identity_bindings(candidate_id,client_id,workload,active,versions)
              SELECT id,'{{Client}}','garage-server',true,'{}' FROM draft
            )
            INSERT INTO identity_application_tests(id,draft_id,client_id,product,requested_by,ticket,created_at,expires_at)
            SELECT gen_random_uuid(),id,'{{Client}}','garage',gen_random_uuid(),
              decode('{{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_ticket)))}}','hex'),now(),now()+interval '30 minutes'
            FROM draft;
            UPDATE identity_client_registrations SET admission_testing=true WHERE client_id='{{Client}}';
            """);

        internal async Task StartAsync(HttpClient browser)
        {
            var html = await browser.GetStringAsync(Link);
            Assert.Contains("Sankrav Garage", html, StringComparison.Ordinal);
            using var started = await GuidedMfaTests.SubmitAsync(browser, "/Account/ApplicationTest", html, new() { ["ticket"] = _ticket });
            Assert.Equal("https://garage.sankrav.test/", started.Headers.Location?.AbsoluteUri);
        }

        internal async Task<HttpStatusCode> RedeemAsync(HttpClient browser, string? before = null)
        {
            var pkce = StubOidcClient.CreatePkce();
            var client = new StubOidcClient(browser);
            var (code, _) = await client.AuthorizeWithCookieAsync(Authorize(Client, Callback, pkce), Callback);
            if (before is not null)
            {
                await RunAsync(before);
            }

            var secret = (await Host.Services.GetRequiredService<IServiceCredentialProvider>()
                .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, Client, default)).Value;
            return (await client.RedeemCodeAsync(new RedeemParams(Client, Callback, code, pkce.Verifier, secret))).StatusCode;
        }

        internal async Task<HttpClient> SignInCustomerAsync()
        {
            await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
                Host, database.HostRuntimeConnectionString, Email, "Asha");
            var browser = OidcProtocolIntegrationTests.CreateBrowserClient(Host);
            await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, Email, Password);
            return browser;
        }

        internal async Task CheckCustomerIsRefusedAsync()
        {
            using var customer = await SignInCustomerAsync();
            using var visitor = OidcProtocolIntegrationTests.CreateBrowserClient(Host);
            foreach (var browser in new[] { customer, visitor })
            {
                using var response = await browser.GetAsync(Authorize(Client, Callback));
                Assert.Contains("error=temporarily_unavailable", response.Headers.Location?.Query, StringComparison.Ordinal);
            }
        }

        // The application normally reports both facts itself after its first sign-in.
        internal Task ReportAsync(bool success) => RunAsync($"""
            UPDATE identity_bindings SET smoke={(success ? "true" : "false")};
            INSERT INTO identity_product_links(product,actor,state,linked_at_utc,updated_at_utc)
            SELECT 'garage',account_id,'active',now(),now() FROM identity_application_tests;
            """);

        internal async Task AdvanceAsync()
        {
            await using var scope = Host.Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<IApplicationTests>().AdvanceAsync(default);
        }

        internal Task<string?> ProgressAsync() => ReadAsync("""
            SELECT concat_ws(',',CASE WHEN signed_in_at IS NOT NULL THEN 'signed_in' END,
              CASE WHEN reported_at IS NOT NULL THEN 'reported' END,CASE WHEN linked_at IS NOT NULL THEN 'linked' END,
              CASE WHEN closed_at IS NOT NULL THEN 'closed' END,CASE WHEN delivered_at IS NOT NULL THEN 'delivered' END,
              CASE WHEN passed THEN 'passed' END,failure) FROM identity_application_tests
            """);

        internal Task<string?> AccountStatusAsync() => ReadAsync("""
            SELECT u."Status" FROM "AspNetUsers" u JOIN identity_application_tests t ON t.account_id=u."Id"
            """);

        internal async Task RunAsync(string sql)
        {
            await using var cmd = _owner.CreateCommand(sql);
            await cmd.ExecuteNonQueryAsync();
        }

        internal async Task<string?> ReadAsync(string sql)
        {
            await using var cmd = _owner.CreateCommand(sql);
            return await cmd.ExecuteScalarAsync() as string;
        }

        public async ValueTask DisposeAsync()
        {
            await Host.DisposeAsync();
            await _owner.DisposeAsync();
        }
    }
}
