using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PortalJourneysAndOidcIntegrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Issuer = "https://accounts.sankrav.test";
    private const string StubWebRedirect = "https://stub.sankrav.test/signin-callback";
    private const string RetailWebRedirect = "https://retail.sankrav.test:9443/api/identity/callback";
    private const string GarageWebRedirect = "https://garage.sankrav.test/api/identity/callback";
    private const string Password = "synthetic portal mfa phrase";
    private static readonly string[] AllLocales =
        ["en-IN", "hi-IN", "ta-IN", "te-IN", "bn-IN", "ml-IN", "kn-IN", "mr-IN", "gu-IN"];
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private static (IdentityHostFactory Root, WebApplicationFactory<Host.Program> App) CreateSut(
        ProvisionedDatabase db,
        string secretsPath,
        bool failSessions = false)
    {
        var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            new QueryCountInterceptor());
        var app = root.WithWebHostBuilder(b =>
        {
            b.UseSetting("Accounts:SmsEnabled", "true");
            b.UseSetting("Delivery:AllowedSmsPrefixes:1", "+120255501");
            if (failSessions)
            {
                b.ConfigureServices(s => s.AddScoped<ISessionService, FailingSessionService>());
            }
        });
        return (root, app);
    }

    [Fact]
    public async Task ContinueAsSwitchAndSharedDevice_EnforceExplicitConfirmationAndTwoPersonIsolation()
    {
        var secretsPath = Path.Combine(_tempDir, $"flow-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string personA = "person.a@sankrav.test";
        const string personB = "person.b@sankrav.test";
        var idA = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, db.HostRuntimeConnectionString, personA, "Person A");
        var idB = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, db.HostRuntimeConnectionString, personB, "Person B");

        var creds = app.Services.GetRequiredService<IServiceCredentialProvider>();
        var stubSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        var retailSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "retail-web-local", default)).Value;
        var garageSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "garage-web-local", default)).Value;
        var validator = new ReferenceIdTokenValidator(Issuer, fixture.RepoRoot);

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var jwks = await browser.GetStringAsync("/.well-known/jwks");
        var stub = new StubOidcClient(browser);

        var pkce1 = StubOidcClient.CreatePkce();
        var (p1, l1) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid profile", "st-1", "nc-1", pkce1.Challenge)));
        var (c1, _) = await stub.SignInAndAuthorizeAsync(l1, await p1.Content.ReadAsStringAsync(), personA, Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, c1, pkce1.Verifier, stubSecret))).StatusCode);

        await VerifyContinueAsForSecondClientAsync(browser, stub, validator, jwks, retailSecret, idA);
        await VerifySharedDeviceTwoPersonSignInAsync(browser, validator, jwks, garageSecret, personB, idB);
    }

    [Fact]
    public async Task PhoneOnlyAddEmailInsideAuthorize_PreservesSubjectAndRejectsCollision()
    {
        var secretsPath = Path.Combine(_tempDir, $"addemail-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string existingEmail = "taken.other@sankrav.test";
        const string invitedEmail = "invited.staff@sankrav.test";
        const string phone = "+12025550177";
        await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, db.HostRuntimeConnectionString, existingEmail, "Other");

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await EnrollAndSignInPhoneOnlyAsync(browser, app, db.HostRuntimeConnectionString, phone);

        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "garage-web-local",
            GarageWebRedirect,
            "openid email",
            "st-inv",
            "nc-inv",
            pkce.Challenge,
            ExtraQuery: $"required_verified_email=true&login_hint={Uri.EscapeDataString(invitedEmail)}"));
        var authResp = await browser.GetAsync(authUrl);
        Assert.Equal(HttpStatusCode.Redirect, authResp.StatusCode);
        var addLoc = authResp.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/Account/AddEmail", addLoc, StringComparison.Ordinal);

        var addHtml = await (await browser.GetAsync(addLoc)).Content.ReadAsStringAsync();
        Assert.Contains(invitedEmail, addHtml, StringComparison.Ordinal);
        Assert.Contains(
            $"{GarageWebRedirect}?error=contact_required&amp;state=st-inv&amp;iss={Uri.EscapeDataString(Issuer)}",
            addHtml,
            StringComparison.Ordinal);

        var returnUrl = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(addHtml, "returnUrl");
        await VerifyAddEmailCollisionAndCompleteAsync(browser, app, db.HostRuntimeConnectionString, addHtml, returnUrl, existingEmail);
        var resumeLoc = await CompleteValidAddEmailAsync(browser, app, db.HostRuntimeConnectionString, addHtml, returnUrl, invitedEmail);

        var stub = new StubOidcClient(browser);
        var (authCode, state) = await stub.AuthorizeWithCookieAsync(resumeLoc, GarageWebRedirect);
        Assert.Equal("st-inv", state);
        var garageSecret = (await app.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "garage-web-local", default)).Value;
        var token = await stub.RedeemCodeAsync(
            new RedeemParams("garage-web-local", GarageWebRedirect, authCode, pkce.Verifier, garageSecret));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var jwks = await browser.GetStringAsync("/.well-known/jwks");
        var id = await new ReferenceIdTokenValidator(Issuer, fixture.RepoRoot)
            .ValidateAsync(token.IdToken!, jwks, "garage-web-local", "nc-inv");
        Assert.Equal(invitedEmail, id!.Email);
        Assert.True(id.EmailVerified);
    }

    [Fact]
    public async Task PersonalDetailsDevicesSignOutReviewAndAllNineLocales_WorkEndToEnd()
    {
        var secretsPath = Path.Combine(_tempDir, $"portal-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string email = "portal.all@sankrav.test";
        var actorId = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(
            app,
            db.HostRuntimeConnectionString,
            email,
            "Original Name");

        using var device1 = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        using var device2 = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(device1, email, Password, remember: true);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(device2, email, Password, remember: false);

        await UpdateAndVerifyPersonalDetailsAsync(device1, db.HostRuntimeConnectionString, actorId, email);
        await VerifyReviewInAllNineLocalesAsync(device1);
        await VerifySignOutEverywhereEndsAllDevicesAsync(device1, device2);
    }

    [Fact]
    public async Task DevicesPage_ShowsUnavailableStateWhenSessionServiceFails()
    {
        var secretsPath = Path.Combine(_tempDir, $"unavail-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (okRoot, okApp) = CreateSut(db, secretsPath, failSessions: false);
        var (failRoot, failApp) = CreateSut(db, secretsPath, failSessions: true);
        await using var _r1 = okRoot;
        await using var _r2 = failRoot;
        using var _a1 = okApp;
        using var _a2 = failApp;

        const string email = "unavail@sankrav.test";
        await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(okApp, db.HostRuntimeConnectionString, email, "Unavail");

        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(okApp);
        var html = await (await browser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["identifier"] = email,
            ["password"] = Password,
        });
        var post = await browser.PostAsync("/Account/SignIn", form);
        var authCookie = post.Headers.GetValues("Set-Cookie")
            .First(c => c.StartsWith("__Host-sankrav-id=", StringComparison.Ordinal))
            .Split(';')[0];

        using var failClient = OidcProtocolIntegrationTests.CreateBrowserClient(failApp);
        using var req = new HttpRequestMessage(HttpMethod.Get, "/Account/Devices");
        req.Headers.Add("Cookie", authCookie);
        var resp = await failClient.SendAsync(req);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        Assert.Contains("data-sessions-unavailable=\"true\"", await resp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private static async Task VerifyContinueAsForSecondClientAsync(
        HttpClient browser,
        StubOidcClient stub,
        ReferenceIdTokenValidator validator,
        string jwks,
        string retailSecret,
        Guid expectedAccountId)
    {
        var pkce2 = StubOidcClient.CreatePkce();
        var retailUrl = StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("retail-web-local", RetailWebRedirect, "openid", "st-2", "nc-2", pkce2.Challenge));
        var authResp = await browser.GetAsync(retailUrl);
        Assert.Equal(HttpStatusCode.Redirect, authResp.StatusCode);
        var continueLoc = authResp.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/Account/ContinueAs", continueLoc, StringComparison.Ordinal);

        using var monitor = new CommandMonitor();
        var continueResp = await browser.GetAsync(continueLoc);
        Assert.Equal(HttpStatusCode.OK, continueResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalContinueAsGet", monitor.Take(), QueryBudgets.PortalContinueAsGet);
        var continueHtml = await continueResp.Content.ReadAsStringAsync();
        Assert.Contains("Sankrav Retail", continueHtml, StringComparison.Ordinal);
        Assert.Contains("p***a@sankrav.test", continueHtml, StringComparison.Ordinal);
        Assert.Contains($"{RetailWebRedirect}?error=access_denied&amp;state=st-2", continueHtml, StringComparison.Ordinal);

        var (c2, _) = await stub.ContinueAsAndAuthorizeAsync(retailUrl, RetailWebRedirect);
        var t2 = await stub.RedeemCodeAsync(new RedeemParams("retail-web-local", RetailWebRedirect, c2, pkce2.Verifier, retailSecret));
        var retailId = await validator.ValidateAsync(t2.IdToken!, jwks, "retail-web-local", "nc-2");
        Assert.Equal(expectedAccountId.ToString("D"), retailId!.Sub);
    }

    private static async Task VerifySharedDeviceTwoPersonSignInAsync(
        HttpClient browser,
        ReferenceIdTokenValidator validator,
        string jwks,
        string garageSecret,
        string personB,
        Guid idB)
    {
        var stub = new StubOidcClient(browser);
        var pkce3 = StubOidcClient.CreatePkce();
        var sharedUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "garage-web-local", GarageWebRedirect, "openid", "st-sh", "nc-sh", pkce3.Challenge, ExtraQuery: "shared_device=true"));
        var sharedAuth = await browser.GetAsync(sharedUrl);
        Assert.Equal(HttpStatusCode.Redirect, sharedAuth.StatusCode);
        var sharedLoc = sharedAuth.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/Account/SignIn", sharedLoc, StringComparison.Ordinal);
        var sharedHtml = await (await browser.GetAsync(sharedLoc)).Content.ReadAsStringAsync();
        Assert.Contains("data-shared-device=\"true\"", sharedHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("Person A", sharedHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("p***a@sankrav.test", sharedHtml, StringComparison.Ordinal);

        var (c3, _) = await stub.SignInAndAuthorizeAsync(sharedLoc, sharedHtml, personB, Password, GarageWebRedirect);
        var t3 = await stub.RedeemCodeAsync(new RedeemParams("garage-web-local", GarageWebRedirect, c3, pkce3.Verifier, garageSecret));
        var garageId = await validator.ValidateAsync(t3.IdToken!, jwks, "garage-web-local", "nc-sh");
        Assert.Equal(idB.ToString("D"), garageId!.Sub);
    }

    private static async Task EnrollAndSignInPhoneOnlyAsync(
        HttpClient browser,
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        string phone)
    {
        var createHtml = await (await browser.GetAsync("/Account/Create?method=phone")).Content.ReadAsStringAsync();
        using var createForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(createHtml),
            ["phone"] = "true",
            ["name"] = "Phone Staff",
            ["language"] = "en-IN",
            ["destination"] = phone,
            ["accepted"] = "true",
        });
        var created = await browser.PostAsync("/Account/Create", createForm);
        Assert.Equal(HttpStatusCode.Redirect, created.StatusCode);
        var verifyHtml = await (await browser.GetAsync(created.Headers.Location)).Content.ReadAsStringAsync();
        var challengeId = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(verifyHtml, "id"));
        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        var otp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, challengeId);

        using var verifyForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(verifyHtml),
            ["id"] = challengeId.ToString(),
            ["purpose"] = "Phone",
            ["value"] = otp,
        });
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/Verify", verifyForm)).StatusCode);
    }

    private static async Task VerifyAddEmailCollisionAndCompleteAsync(
        HttpClient browser,
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        string addHtml,
        string returnUrl,
        string existingEmail)
    {
        _ = app;
        _ = hostCs;
        using var collideForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(addHtml),
            ["returnUrl"] = returnUrl,
            ["email"] = existingEmail,
        });
        var collideResp = await browser.PostAsync("/Account/AddEmail?handler=Start", collideForm);
        Assert.Equal(HttpStatusCode.OK, collideResp.StatusCode);
        Assert.Contains(
            Errors.Portal.EmailCannotBeAdded.Description,
            await collideResp.Content.ReadAsStringAsync(),
            StringComparison.Ordinal);
    }

    private static async Task<string> CompleteValidAddEmailAsync(
        HttpClient browser,
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        string addHtml,
        string returnUrl,
        string invitedEmail)
    {
        using var startForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(addHtml),
            ["returnUrl"] = returnUrl,
            ["email"] = invitedEmail,
        });
        using var monitor = new CommandMonitor();
        var startResp = await browser.PostAsync("/Account/AddEmail?handler=Start", startForm);
        Assert.Equal(HttpStatusCode.Redirect, startResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalAddEmailStartPost", monitor.Take(), QueryBudgets.PortalAddEmailStartPost);

        var codeHtml = await (await browser.GetAsync(startResp.Headers.Location)).Content.ReadAsStringAsync();
        var emailChallengeId = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(codeHtml, "challengeId"));
        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        var emailOtp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, emailChallengeId);

        using var confirmEmailForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(codeHtml),
            ["returnUrl"] = returnUrl,
            ["challengeId"] = emailChallengeId.ToString(),
            ["code"] = emailOtp,
        });
        _ = monitor.Take();
        var resumeResp = await browser.PostAsync("/Account/AddEmail?handler=Verify", confirmEmailForm);
        Assert.Equal(HttpStatusCode.Redirect, resumeResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalAddEmailConfirmPost", monitor.Take(), QueryBudgets.PortalAddEmailConfirmPost);
        return resumeResp.Headers.Location!.OriginalString;
    }

    private static async Task UpdateAndVerifyPersonalDetailsAsync(
        HttpClient browser,
        string hostCs,
        Guid actorId,
        string email)
    {
        var pdResp = await browser.GetAsync("/Account/PersonalDetails");
        Assert.Equal(HttpStatusCode.OK, pdResp.StatusCode);
        Assert.Contains("no-store", pdResp.Headers.CacheControl?.ToString() ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Equal("no-referrer", pdResp.Headers.GetValues("Referrer-Policy").Single());
        var pdHtml = await pdResp.Content.ReadAsStringAsync();
        Assert.Contains(email, pdHtml, StringComparison.Ordinal);

        using var profForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(pdHtml),
            ["displayName"] = "Updated Display Name",
            ["givenName"] = "Updated",
            ["familyName"] = "Customer",
            ["language"] = "ta-IN",
        });
        Assert.Equal(
            HttpStatusCode.Redirect,
            (await browser.PostAsync("/Account/PersonalDetails?handler=Profile", profForm)).StatusCode);

        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            """
            SELECT "ProfileVersion", security_revision, given_name, family_name, "Language"
            FROM public."AspNetUsers" WHERE "Id"=@id
            """,
            conn);
        cmd.Parameters.AddWithValue("id", actorId);
        await using var r = await cmd.ExecuteReaderAsync();
        Assert.True(await r.ReadAsync());
        Assert.Equal(2L, r.GetInt64(0));
        Assert.Equal(2L, r.GetInt64(1));
        Assert.Equal("Updated", r.GetString(2));
        Assert.Equal("Customer", r.GetString(3));
        Assert.Equal("ta-IN", r.GetString(4));
    }

    private static async Task VerifyReviewInAllNineLocalesAsync(HttpClient browser)
    {
        foreach (var loc in AllLocales)
        {
            var resp = await browser.GetAsync($"/Account/Review?lang={loc}");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var html = await resp.Content.ReadAsStringAsync();
            Assert.Contains($"lang=\"{loc}\"", html, StringComparison.Ordinal);
            Assert.Contains("data-review-choice=\"leave-business\"", html, StringComparison.Ordinal);
            Assert.Contains("data-review-choice=\"close-product\"", html, StringComparison.Ordinal);
            Assert.Contains("data-review-choice=\"whole-account\"", html, StringComparison.Ordinal);
            Assert.DoesNotContain("evil.example", html, StringComparison.Ordinal);
        }
    }

    private static async Task VerifySignOutEverywhereEndsAllDevicesAsync(HttpClient device1, HttpClient device2)
    {
        var devHtml = await (await device1.GetAsync("/Account/Devices?lang=en-IN")).Content.ReadAsStringAsync();
        using var allForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(devHtml),
            ["confirmed"] = "true",
        });
        var outAll = await device1.PostAsync("/Account/Devices?handler=SignOutEverywhere", allForm);
        Assert.Equal(HttpStatusCode.Redirect, outAll.StatusCode);
        Assert.Contains("signedOutAll=True", outAll.Headers.Location?.OriginalString ?? "", StringComparison.OrdinalIgnoreCase);

        var dev2Check = await device2.GetAsync("/Account/Index");
        Assert.Equal(HttpStatusCode.Redirect, dev2Check.StatusCode);
        Assert.StartsWith("/Account/SignIn", dev2Check.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private sealed class FailingSessionService : ISessionService
    {
        public Task<ErrorOr.ErrorOr<ProviderSessionRecord>> CreateSessionAsync(CreateSessionCommand command, CancellationToken ct) =>
            Task.FromResult<ErrorOr.ErrorOr<ProviderSessionRecord>>(Errors.Portal.SessionsUnavailable);

        public Task<ErrorOr.ErrorOr<ErrorOr.Success>> UpgradeSessionAssuranceAsync(
            string sessionId, Guid accountId, long securityRevision, IReadOnlyList<string> amr, CancellationToken ct) =>
            Task.FromResult<ErrorOr.ErrorOr<ErrorOr.Success>>(Errors.Portal.SessionsUnavailable);

        public Task<ErrorOr.ErrorOr<DevicesSnapshot>> GetDevicesAsync(
            Guid accountId, string currentSessionId, DateTimeOffset? beforeLastSeenUtc, string? beforeSessionId, CancellationToken ct) =>
            Task.FromResult<ErrorOr.ErrorOr<DevicesSnapshot>>(Errors.Portal.SessionsUnavailable);

        public Task<ErrorOr.ErrorOr<ErrorOr.Success>> SignOutSessionAsync(
            Guid accountId, string targetSessionId, string reason, CancellationToken ct,
            string? originProduct = null, string? originClient = null) =>
            Task.FromResult<ErrorOr.ErrorOr<ErrorOr.Success>>(Errors.Portal.SessionsUnavailable);

        public Task<ErrorOr.ErrorOr<SignOutEverywhereResult>> SignOutEverywhereAsync(
            Guid accountId, long expectedRevision, CancellationToken ct) =>
            Task.FromResult<ErrorOr.ErrorOr<SignOutEverywhereResult>>(Errors.Portal.SessionsUnavailable);
    }
}
