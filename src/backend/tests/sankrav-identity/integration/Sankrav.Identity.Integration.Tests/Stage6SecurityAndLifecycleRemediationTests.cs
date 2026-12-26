using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6SecurityAndLifecycleRemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string RetailWebRedirect = "https://retail.sankrav.test:9443/api/identity/callback";
    private const string GarageWebRedirect = "https://garage.sankrav.test/api/identity/callback";
    private const string Password = "synthetic oidc phrase";

    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // High #5: All operational event-key, delivery-control, and account-lifecycle commands work via CLI.
    [Fact]
    public async Task CliOperations_ExecuteEventKeysControlsAndAccountLifecycleWithoutInternalEndpoints()
    {
        var (db, _, _) = await CreateStackAsync();
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var (_, jwk2) = SecretStoreKeyMaterialProvider.GenerateEventSigningKeyPair("ekid-cli-2026-02");

        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", db.HostRuntimeConnectionString);
        try
        {
            Assert.Equal(0, await Migrations.Program.Main(["list-event-keys"]));
            Assert.Equal(0, await Migrations.Program.Main(["register-event-key", "ekid-cli-2026-02", "--public-jwk", jwk2]));
            Assert.Equal(0, await Migrations.Program.Main(["promote-event-key", "ekid-cli-2026-02", "--force"]));
            Assert.Equal(0, await Migrations.Program.Main(["retire-event-key", "ekid-local-2026-01", "--force"]));
            Assert.Equal(1, await Migrations.Program.Main(["deny-event-key", "missing-kid"]));
            Assert.Equal(2, await Migrations.Program.Main(["register-event-key", "ekid-no-jwk"]));
            Assert.Equal(2, await Migrations.Program.Main(["promote-event-key"]));
            Assert.Equal(0, await Migrations.Program.Main(["list-delivery-controls"]));
            Assert.Equal(0, await Migrations.Program.Main(["disable-account", actorId.ToString("D"), "--reason", "CLI"]));
            Assert.Equal(0, await Migrations.Program.Main(["enable-account", actorId.ToString("D"), "--reason", "OK"]));
            Assert.Equal(0, await Migrations.Program.Main([
                "request-deletion-review", actorId.ToString("D"), "--case-id", "cli-case-1",
            ]));
            Assert.Equal(1, await Migrations.Program.Main([
                "withdraw-contact-verification", actorId.ToString("D"), Guid.NewGuid().ToString("D"), "--reason", "Missing",
            ]));
            Assert.Equal(2, await Migrations.Program.Main(["withdraw-contact-verification", actorId.ToString("D")]));
            Assert.Equal(2, await Migrations.Program.Main(["disable-account", "not-a-guid"]));
            Assert.Equal(1, await Migrations.Program.Main(["close-account", actorId.ToString("D"), "--reason", "Done"]));
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", null);
        }
    }

    // Medium #6: Racing TerminateAsync against SignOutEverywhereAsync produces zero deadlocks.
    [Fact]
    public async Task ConcurrentTerminateAndSignOutEverywhere_NeverDeadlocks()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        long rev = 1;
        for (var i = 0; i < 30; i++)
        {
            var sid = $"race-dl-{i}";
            await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
                db.DeployerConnectionString, new(actorId, sid, "retail-web-local", "retail", rev));
            await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
                db.DeployerConnectionString, new(actorId, sid, "garage-web-local", "garage", rev));

            var t1 = Task.Run(async () =>
            {
                using var s = host.Services.CreateScope();
                var backend = s.ServiceProvider.GetRequiredService<IBackendSessionService>();
                return await backend.TerminateAsync("retail", new Binding(actorId.ToString("D"), sid), default);
            });
            var t2 = Task.Run(async () =>
            {
                using var s = host.Services.CreateScope();
                var sessions = s.ServiceProvider.GetRequiredService<ISessionService>();
                return await sessions.SignOutEverywhereAsync(actorId, rev, default);
            });

            var (r1, r2) = (await t1, await t2);
            Assert.False(r1.IsError, $"Terminate failed iter {i}");
            Assert.False(r2.IsError, $"SignOutEverywhere failed iter {i}");
            rev = r2.Value.NewSecurityRevision;
        }
    }

    // Medium #8 & #15: Disconnect+relink allows fresh sign-in; spoofed client_id cannot suppress Garage logout.
    [Fact]
    public async Task DisconnectRelinkAllowsSignIn_AndSpoofedLogoutClientIdDoesNotSuppressGarage()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.relink@sankrav.test", "Stage6 Relink");
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "retail-web-local", default)).Value;
        var garageSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "garage-web-local", default)).Value;

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var stub = new StubOidcClient(browser);
        _ = await SignInInitialAsync(stub, "retail-web-local", RetailWebRedirect, retailSecret, "s6.relink@sankrav.test");

        await SendSignalAsync(host, "retail", new Signal("rl-1", actorId.ToString("D"), SignalTypes.LinkEstablished), expectOk: true);
        await SendSignalAsync(host, "retail", new Signal("rl-2", actorId.ToString("D"), SignalTypes.ApplicationDisconnect), expectOk: true);
        await Task.Delay(15);
        await SendSignalAsync(host, "retail", new Signal("rl-3", actorId.ToString("D"), SignalTypes.LinkEstablished), expectOk: true);

        await Task.Delay(15);
        _ = await SignInSecondClientAsync(stub, "retail-web-local", RetailWebRedirect, retailSecret);
        _ = await SignInSecondClientAsync(stub, "garage-web-local", GarageWebRedirect, garageSecret);

        var logout = await LogoutConfirmation.SubmitAsync(browser, "/connect/logout?client_id=garage-web-local");
        Assert.True((int)logout.StatusCode is >= 200 and < 400);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, host.CreateClient(), workerSecrets);
        _ = await worker.Processor.ProcessBatchAsync(default);
        Assert.NotEmpty(worker.Garage.Envelopes);
        Assert.NotEmpty(worker.Garage.Logouts);
    }

    // Medium #9, #10, #12: Pending disable->enable stays pending; foreign link denied; MFA keeps current device.
    [Fact]
    public async Task PendingEnableStaysPending_ForeignLinkDenied_AndPortalMfaKeepsCurrentDevice()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;

        await AssertPendingDisableEnableStaysPendingAsync(host, db.DeployerConnectionString);

        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.keep@sankrav.test", "Stage6 Keep");
        var rev = await GetRevisionAsync(db.DeployerConnectionString, actorId);
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-keep-cur", "retail-web-local", "retail", rev));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-keep-oth", "retail-web-local", "retail", rev));

        await SendSignalAsync(host, "garage", new Signal("for-1", actorId.ToString("D"), SignalTypes.LinkEstablished), expectOk: false);
        await EnrollMfaPreservingSessionAsync(host, actorId, rev, "sid-keep-cur");

        using var http = host.CreateClient();
        await AssertCurrentActiveOtherInactiveAsync(host, http, actorId);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        _ = await worker.Processor.ProcessBatchAsync(default);
        var logout = Assert.Single(worker.Retail.Logouts);
        Assert.Equal("sid-keep-oth", logout.Sid);
        Assert.Null(logout.Sub);
    }

    // Low #1: Devices page renders localized heading/pending text and DisplayName (not raw slug).
    [Fact]
    public async Task DevicesPage_RendersLocalizedLinkedProductsAndDisplayName()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.hi@sankrav.test", "Stage6 Hindi");
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "retail-web-local", default)).Value;

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var stub = new StubOidcClient(browser);
        _ = await SignInInitialAsync(stub, "retail-web-local", RetailWebRedirect, retailSecret, "s6.hi@sankrav.test");
        await SendSignalAsync(host, "retail", new Signal("hi-link", actorId.ToString("D"), SignalTypes.LinkEstablished), expectOk: true);

        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 1, LifecycleEventTypes.ProfileChanged, "{\"profileVersion\":2}", 10, DateTimeOffset.UtcNow));

        var devicesResp = await browser.GetAsync("/Account/Devices?lang=hi-IN");
        Assert.Equal(HttpStatusCode.OK, devicesResp.StatusCode);
        var html = WebUtility.HtmlDecode(await devicesResp.Content.ReadAsStringAsync());
        Assert.Contains("जुड़े उत्पाद", html, StringComparison.Ordinal);
        Assert.Contains("Sankrav Retail", html, StringComparison.Ordinal);
        Assert.Contains("1 लंबित", html, StringComparison.Ordinal);
        Assert.DoesNotContain("1 pending", html, StringComparison.Ordinal);
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host, string WorkerSecrets)> CreateStackAsync()
    {
        var hostSecrets = Path.Combine(_tempDir, $"h-{Guid.NewGuid():N}.json");
        var workerSecrets = Path.Combine(_tempDir, $"w-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(
            seedFixtures: true, hostSecretsPath: hostSecrets, workerSecretsPath: workerSecrets);
        var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host, workerSecrets);
    }

    internal static async Task SendSignalAsync(IdentityHostFactory host, string product, Signal signal, bool expectOk)
    {
        using var client = host.CreateClient();
        var credentials = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var key = (await credentials.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, product, default)).Value;
        using var response = await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(
            client, "/api/v1/signals", JsonSerializer.Serialize(signal, ContractJson.Default.Signal), key);
        Assert.Equal(expectOk ? HttpStatusCode.OK : HttpStatusCode.Forbidden, response.StatusCode);
    }

    private static async Task AssertPendingDisableEnableStaysPendingAsync(IdentityHostFactory host, string deployerCs)
    {
        var pendingActor = await CreatePendingAccountAsync(host, deployerCs);
        using var scope = host.Services.CreateScope();
        var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
        var dis = await lifecycle.DisableAccountAsync(pendingActor, "Suspicious signup", "ops:test", default);
        Assert.False(dis.IsError);
        Assert.Equal("disabled", dis.Value.Status);

        var en = await lifecycle.EnableAccountAsync(pendingActor, "Reviewed", "ops:test", default);
        Assert.False(en.IsError);
        Assert.Equal("pending", en.Value.Status);
    }

    private static async Task EnrollMfaPreservingSessionAsync(
        IdentityHostFactory host,
        Guid actorId,
        long rev,
        string currentSid)
    {
        using var scope = host.Services.CreateScope();
        var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        var challenge = mfa.BeginEnrollment("s6.keep@sankrav.test", "Sankrav");
        TotpAlgorithm.TryBase32Decode(challenge.SharedKeyBase32, out var keyBytes);
        var code = TotpAlgorithm.ComputeCode(keyBytes, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        var confirmed = await mfa.ConfirmEnrollmentAsync(
            new ConfirmMfaEnrollmentRequest(actorId, rev, challenge.SharedKeyBase32, code, "Phone", currentSid),
            default);
        Assert.False(confirmed.IsError);
    }

    private static async Task AssertCurrentActiveOtherInactiveAsync(
        IdentityHostFactory host,
        HttpClient http,
        Guid actorId)
    {
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var key = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var req = JsonSerializer.Serialize(
            new StatusRequest([
                new Binding(actorId.ToString("D"), "sid-keep-cur"),
                new Binding(actorId.ToString("D"), "sid-keep-oth"),
            ]),
            ContractJson.Default.StatusRequest);
        var status = JsonSerializer.Deserialize(
            await (await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(http, "/api/v1/status", req, key))
                .Content.ReadAsStringAsync(),
            ContractJson.Default.StatusResponse)!;
        Assert.True(status.Items[0].Active);
        Assert.False(status.Items[1].Active);
    }

    private static async Task<Guid> CreatePendingAccountAsync(IdentityHostFactory host, string deployerCs)
    {
        using var scope = host.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var req = await accounts.RequestAsync(
            new ProofRequest(
                ProofPurpose.Enrollment,
                "s6.pending@sankrav.test",
                new RequestOrigin("portal", "test"),
                new Registration("Pending User", "en-IN", true),
                Password),
            default);
        Assert.False(req.IsError);

        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT actor FROM public.account_challenge WHERE id=@cid", conn);
        cmd.Parameters.AddWithValue("cid", req.Value);
        return (Guid)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task<long> GetRevisionAsync(string cs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT security_revision FROM public.\"AspNetUsers\" WHERE \"Id\"=@a", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task<string> SignInInitialAsync(
        StubOidcClient stub,
        string clientId,
        string redirectUri,
        string secret,
        string email)
    {
        var pkce = StubOidcClient.CreatePkce();
        var url = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            clientId, redirectUri, "openid profile email", "st-r1", "nc-r1", pkce.Challenge));
        var (page, loc) = await stub.StartInteractiveAuthorizeAsync(url);
        var (code, _) = await stub.SignInAndAuthorizeAsync(loc, await page.Content.ReadAsStringAsync(), email, Password, redirectUri);
        var tok = await stub.RedeemCodeAsync(new RedeemParams(clientId, redirectUri, code, pkce.Verifier, secret, UseBasicAuth: true));
        Assert.Equal(HttpStatusCode.OK, tok.StatusCode);
        return tok.IdToken!;
    }

    private static async Task<string> SignInSecondClientAsync(
        StubOidcClient stub,
        string clientId,
        string redirectUri,
        string secret)
    {
        var pkce = StubOidcClient.CreatePkce();
        var url = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            clientId, redirectUri, "openid profile email", "st-r2", "nc-r2", pkce.Challenge));
        var (code, _) = await stub.ContinueAsAndAuthorizeAsync(url, redirectUri);
        var tok = await stub.RedeemCodeAsync(new RedeemParams(clientId, redirectUri, code, pkce.Verifier, secret, UseBasicAuth: true));
        Assert.Equal(HttpStatusCode.OK, tok.StatusCode);
        return tok.IdToken!;
    }
}
