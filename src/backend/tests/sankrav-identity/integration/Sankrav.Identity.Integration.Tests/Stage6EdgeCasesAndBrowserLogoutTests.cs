using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Controllers;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6EdgeCasesAndBrowserLogoutTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string RetailWebRedirect = "https://retail.sankrav.test:9443/api/identity/callback";
    private const string RetailWebLogout = "https://retail.sankrav.test:9443/auth/logout-callback";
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

    [Fact]
    public async Task BrowserEndSession_ValidatesRedirect_RevokesSessionAndExcludesOriginatingProduct()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.logout@sankrav.test", "Stage6 Logout");
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "retail-web-local", default)).Value;
        var garageSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "garage-web-local", default)).Value;

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var stub = new StubOidcClient(browser);
        var retailIdToken = await SignInClientAsync(
            stub, "retail-web-local", RetailWebRedirect, retailSecret, "s6.logout@sankrav.test");
        _ = await SignInSecondClientWithCookieAsync(stub, "garage-web-local", GarageWebRedirect, garageSecret);

        using var bare = await browser.GetAsync("/connect/logout");
        Assert.StartsWith("/Account/ConfirmLogout?", bare.Headers.Location!.OriginalString, StringComparison.Ordinal);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = "retail-web-local" });
        using var untrusted = await browser.PostAsync("/connect/logout", form);
        Assert.StartsWith("/Account/ConfirmLogout?", untrusted.Headers.Location!.OriginalString, StringComparison.Ordinal);
        using var forged = await browser.GetAsync("/connect/logout?completion=bogus");
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        using var mismatch = await browser.GetAsync(
            $"/connect/logout?client_id=garage-web-local&id_token_hint={Uri.EscapeDataString(retailIdToken)}");
        Assert.Equal(HttpStatusCode.BadRequest, mismatch.StatusCode);

        var badLogout = await browser.GetAsync(
            $"/connect/logout?id_token_hint={Uri.EscapeDataString(retailIdToken)}" +
            $"&post_logout_redirect_uri={Uri.EscapeDataString("https://evil.example/phish")}");
        Assert.Equal(HttpStatusCode.BadRequest, badLogout.StatusCode);

        var goodLogout = await browser.GetAsync(
            $"/connect/logout?id_token_hint={Uri.EscapeDataString(retailIdToken)}" +
            $"&post_logout_redirect_uri={Uri.EscapeDataString(RetailWebLogout)}&state=bye-1");
        Assert.Equal(HttpStatusCode.Redirect, goodLogout.StatusCode);
        Assert.StartsWith(RetailWebLogout, goodLogout.Headers.Location!.ToString(), StringComparison.Ordinal);
        Assert.Contains("state=bye-1", goodLogout.Headers.Location!.ToString(), StringComparison.Ordinal);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, host.CreateClient(), workerSecrets);
        _ = await worker.Processor.ProcessBatchAsync(default);

        Assert.Empty(worker.Retail.Envelopes);
        Assert.Empty(worker.Retail.Logouts);
        var garageBatch = Assert.Single(worker.Garage.Envelopes);
        var garageEv = Assert.Single(garageBatch.Events);
        Assert.Equal(LifecycleEventTypes.SessionRevoked, garageEv.Type);
        Assert.Equal(actorId.ToString("D"), garageEv.Sub);
        Assert.Single(worker.Garage.Logouts);
    }

    [Fact]
    public async Task ProfileChange_ContactVerificationWithdrawal_AndPasswordChange_EmitContractEvents()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.events@sankrav.test", "Stage6 Events");
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-ev-1", "retail-web-local", "retail", 1));
        await SeedProductLinkAsync(db.DeployerConnectionString, "retail", actorId);

        await ApplyProfileAndPasswordChangesAsync(host, actorId);
        await SeedSecondaryVerifiedPhoneContactAsync(db.DeployerConnectionString, actorId);
        using var http = host.CreateClient();
        var revBeforeWithdraw = await GetSecurityRevisionAsync(db.DeployerConnectionString, actorId);
        var contactId = await GetFirstContactIdAsync(db.DeployerConnectionString, actorId);
        await WithdrawVerificationViaAdminAsync(host, http, actorId, contactId);
        Assert.Equal(revBeforeWithdraw + 1, await GetSecurityRevisionAsync(db.DeployerConnectionString, actorId));
        await AssertZeroActiveSessionsAsync(db.DeployerConnectionString, actorId);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        _ = await worker.Processor.ProcessBatchAsync(default);
        var eventTypes = worker.Retail.Envelopes.SelectMany(e => e.Events).Select(e => e.Type).ToArray();
        Assert.Contains(LifecycleEventTypes.ProfileChanged, eventTypes);
        Assert.Contains(LifecycleEventTypes.SecurityRevisionChanged, eventTypes);
        Assert.Contains(LifecycleEventTypes.VerificationWithdrawn, eventTypes);

        await AssertActiveContactVersionAsync(db.DeployerConnectionString, host, http, actorId, expectedContactVersion: 2);
    }

    [Fact]
    public async Task SignOutEverywhere_RacingCodeRedemption_RejectsStaleCodeAndLeavesZeroActiveSessions()
    {
        var (db, host, _) = await CreateStackAsync();
        await using var hostLease = host;
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "s6.race@sankrav.test", "Stage6 Race");
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "retail-web-local", default)).Value;

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var stub = new StubOidcClient(browser);
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "retail-web-local", RetailWebRedirect, "openid profile email", "st-race", "nc-race", pkce.Challenge));
        var (signInPage, signInLoc) = await stub.StartInteractiveAuthorizeAsync(authUrl);
        var signInHtml = await signInPage.Content.ReadAsStringAsync();
        var (code, _) = await stub.SignInAndAuthorizeAsync(
            signInLoc, signInHtml, "s6.race@sankrav.test", Password, RetailWebRedirect);

        var currentRev = await GetSecurityRevisionAsync(db.DeployerConnectionString, actorId);
        using (var scope = host.Services.CreateScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
            var rev = await sessions.SignOutEverywhereAsync(actorId, currentRev, default);
            Assert.False(rev.IsError);
        }

        var redeem = await stub.RedeemCodeAsync(new RedeemParams(
            "retail-web-local", RetailWebRedirect, code, pkce.Verifier, retailSecret, UseBasicAuth: true));
        Assert.Equal(HttpStatusCode.BadRequest, redeem.StatusCode);

        await AssertZeroActiveSessionsAsync(db.DeployerConnectionString, actorId);
    }

    [Fact]
    public async Task MultiPageStreamingSnapshotAndBlockedProductIsolation_StayOrderedAndBounded()
    {
        var (db, host, workerSecrets) = await CreateStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");

        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "retail", 35, DateTimeOffset.UtcNow);
        await Stage6SessionsEventsLogoutIntegrationTests.SeedOutboxBacklogAsync(
            db.DeployerConnectionString, actorId, "garage", 300, DateTimeOffset.UtcNow);

        var collected = await DrainAllSnapshotPositionsAsync(http, retailStatusKey, pageLimit: 10);
        Assert.Equal(Enumerable.Range(1, 35).Select(i => (long)i), collected);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets);
        worker.Garage.FaultMode = StubFaultMode.FailNextCount;
        worker.Garage.RemainingFailures = 1000;

        var memBefore = GC.GetTotalMemory(forceFullCollection: true);
        for (var i = 0; i < 4; i++)
        {
            _ = await worker.Processor.ProcessBatchAsync(default);
        }

        var memAfter = GC.GetTotalMemory(forceFullCollection: true);
        Assert.Equal(35, worker.Retail.Envelopes.Sum(e => e.Events.Length));
        Assert.Empty(worker.Garage.Envelopes);
        Assert.True(memAfter - memBefore < 32L * 1024 * 1024, $"Unexpected worker heap jump: {memAfter - memBefore} bytes");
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

    private static async Task ApplyProfileAndPasswordChangesAsync(IdentityHostFactory host, Guid actorId)
    {
        using var scope = host.Services.CreateScope();
        var portal = scope.ServiceProvider.GetRequiredService<IPortalOperations>();
        var updated = await portal.UpdateProfileAsync(
            new UpdateProfileCommand(actorId, "Updated Stage6", "Stage6", "User", "en"), default);
        Assert.False(updated.IsError);

        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var signedIn = await accounts.SignInAsync(
            "s6.events@sankrav.test", Password, new RequestOrigin("portal", "test"), default);
        Assert.False(signedIn.IsError);
        var pw = await accounts.SetPasswordAsync(signedIn.Value, "brand new stage6 phrase", default);
        Assert.False(pw.IsError);
    }

    private static async Task WithdrawVerificationViaAdminAsync(
        IdentityHostFactory host,
        HttpClient http,
        Guid actorId,
        Guid contactId)
    {
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var adminKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.PlatformAdmin, "host", default)).Value;
        using var req = new HttpRequestMessage(
            HttpMethod.Post, $"/internal/platform/accounts/{actorId:D}/withdraw-contact-verification");
        req.Headers.Add(InternalServiceAuthenticationHandler.KeyHeaderName, adminKey);
        req.Headers.Add(
            InternalServiceAuthenticationHandler.ScopeHeaderName, InternalServiceAuthenticationHandler.PlatformAdminScope);
        req.Content = new StringContent(
            JsonSerializer.Serialize(new WithdrawContactRequest(contactId, "Bounce detected")),
            Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(req)).StatusCode);
    }

    private static async Task SeedProductLinkAsync(string deployerCs, string product, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_product_links
              (product, actor, state, linked_at_utc, protected_history, updated_at_utc)
            VALUES (@p, @a, 'active', now(), false, now())
            ON CONFLICT (product, actor) DO NOTHING;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("p", product);
        cmd.Parameters.AddWithValue("a", actorId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<Guid> GetFirstContactIdAsync(string deployerCs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT id FROM public.account_contact WHERE actor=@a AND kind='email' LIMIT 1", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        return (Guid)(await cmd.ExecuteScalarAsync())!;
    }

    private static async Task SeedSecondaryVerifiedPhoneContactAsync(string deployerCs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.account_contact
              (id, actor, kind, purpose, original, normalized, state, verified_at, notice, revision)
            VALUES
              (gen_random_uuid(), @a, 'phone', 'login', '+919999000011', '+919999000011', 'verified', now(), '\x01'::bytea, 1)
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("a", actorId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<long> GetSecurityRevisionAsync(string deployerCs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT security_revision FROM public.\"AspNetUsers\" WHERE \"Id\"=@a", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task AssertActiveContactVersionAsync(
        string deployerCs,
        IdentityHostFactory host,
        HttpClient http,
        Guid actorId,
        long expectedContactVersion)
    {
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var currentRev = await GetSecurityRevisionAsync(deployerCs, actorId);
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            deployerCs, new(actorId, "sid-ev-2", "retail-web-local", "retail", currentRev));
        var statusBody = JsonSerializer.Serialize(
            new StatusRequest([new Binding(actorId.ToString("D"), "sid-ev-2")]),
            ContractJson.Default.StatusRequest);
        var status = JsonSerializer.Deserialize(
            await (await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(http, "/api/v1/status", statusBody, retailStatusKey))
                .Content.ReadAsStringAsync(),
            ContractJson.Default.StatusResponse)!;
        Assert.True(status.Items[0].Active);
        Assert.Equal(expectedContactVersion, status.Items[0].ContactVersion);
    }

    private static async Task AssertZeroActiveSessionsAsync(string deployerCs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(deployerCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT count(*) FROM public.identity_provider_sessions WHERE actor=@a AND revoked_at_utc IS NULL", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
    }

    private static async Task<List<long>> DrainAllSnapshotPositionsAsync(
        HttpClient http,
        string retailStatusKey,
        int pageLimit)
    {
        var collected = new List<long>();
        long cursor = 0;
        while (true)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/snapshot?after={cursor}&limit={pageLimit}");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", retailStatusKey);
            var resp = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var snap = JsonSerializer.Deserialize(await resp.Content.ReadAsStringAsync(), ContractJson.Default.Snapshot)!;
            foreach (var item in snap.Items)
            {
                collected.Add(item.Position);
            }

            if (snap.NextKey is null)
            {
                break;
            }

            cursor = snap.NextKey.Value;
        }

        return collected;
    }

    private static async Task<string> SignInClientAsync(
        StubOidcClient stub,
        string clientId,
        string redirectUri,
        string clientSecret,
        string email)
    {
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            clientId, redirectUri, "openid profile email", "st-1", "nc-1", pkce.Challenge));
        var (signInPage, signInLoc) = await stub.StartInteractiveAuthorizeAsync(authUrl);
        var signInHtml = await signInPage.Content.ReadAsStringAsync();
        var (code, _) = await stub.SignInAndAuthorizeAsync(signInLoc, signInHtml, email, Password, redirectUri);
        var token = await stub.RedeemCodeAsync(new RedeemParams(
            clientId, redirectUri, code, pkce.Verifier, clientSecret, UseBasicAuth: true));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        return token.IdToken!;
    }

    private static async Task<string> SignInSecondClientWithCookieAsync(
        StubOidcClient stub,
        string clientId,
        string redirectUri,
        string clientSecret)
    {
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            clientId, redirectUri, "openid profile email", "st-2", "nc-2", pkce.Challenge));
        var (code, _) = await stub.ContinueAsAndAuthorizeAsync(authUrl, redirectUri);
        var token = await stub.RedeemCodeAsync(new RedeemParams(
            clientId, redirectUri, code, pkce.Verifier, clientSecret, UseBasicAuth: true));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        return token.IdToken!;
    }
}
