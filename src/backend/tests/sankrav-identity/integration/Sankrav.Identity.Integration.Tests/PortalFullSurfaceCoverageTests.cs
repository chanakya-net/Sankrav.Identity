using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PortalFullSurfaceCoverageTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Password = "synthetic portal mfa phrase";
    private const string UpdatedPassword = "fresh synthetic portal password";
    private const string StubWebRedirect = "https://stub.sankrav.test/signin-callback";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class StepClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 19, 14, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(int seconds) => _now = _now.AddSeconds(seconds);
    }

    private static (IdentityHostFactory Root, WebApplicationFactory<Host.Program> App, StepClock Clock) CreateSut(
        ProvisionedDatabase db,
        string secretsPath)
    {
        var clock = new StepClock();
        var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            new QueryCountInterceptor());
        var app = root.WithWebHostBuilder(b =>
        {
            b.UseSetting("Accounts:SmsEnabled", "true");
            b.UseSetting("Delivery:AllowedSmsPrefixes:1", "+120255501");
            b.ConfigureServices(s => s.AddSingleton<TimeProvider>(clock));
        });
        return (root, app, clock);
    }

    [Fact]
    public async Task SecurityAndPersonalPortalHandlers_CoverPasswordMfaRemovalContactAddAndForgotPassword()
    {
        var secretsPath = Path.Combine(_tempDir, $"cov-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string email = "full.surface@sankrav.test";
        await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, db.HostRuntimeConnectionString, email, "Surface User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);

        clock.Advance(65);
        await VerifyForgotPasswordPageAsync(browser, email);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);
        await VerifyPersonalDetailsErrorsAndAddContactAsync(browser, app, db.HostRuntimeConnectionString, "+12025550188");
        await VerifySecurityPasswordMfaAndMethodRemovalAsync(browser, clock);
    }

    [Fact]
    public async Task ContinueAsSwitchVerifyCancelAndDevicesSignOutHere_WorkEndToEnd()
    {
        var secretsPath = Path.Combine(_tempDir, $"cov2-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string email = "switch.dev@sankrav.test";
        var actorId = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, db.HostRuntimeConnectionString, email, "Switch User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);

        // ContinueAs Switch ends current browser session and redirects to SignIn.
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", StubWebRedirect, "openid", "st-sw", "nc-sw", pkce.Challenge));
        var authResp = await browser.GetAsync(authUrl);
        Assert.Equal(HttpStatusCode.Redirect, authResp.StatusCode);
        var contHtml = await (await browser.GetAsync(authResp.Headers.Location)).Content.ReadAsStringAsync();
        using var switchForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(contHtml),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(contHtml, "returnUrl"),
        });
        var swResp = await browser.PostAsync("/Account/ContinueAs?handler=Switch", switchForm);
        Assert.Equal(HttpStatusCode.Redirect, swResp.StatusCode);
        Assert.StartsWith("/Account/SignIn", swResp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // Sign back in, bind a connected product via OIDC, test Devices SignOutHere, SignOutEverywhere, and VerifyAdditional.
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);
        await BindStubWebClientAsync(browser, app);
        await VerifyDevicesSignOutHereAndErrorsAsync(browser, app, actorId);

        // Verify SignIn Switch/Code/Reset handlers and Verify Reset page.
        await VerifySignInAuxHandlersAndResetAsync(browser, app, db.HostRuntimeConnectionString, email, clock);

        // VerifyAdditional cancel & step-up TOTP path.
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, UpdatedPassword);
        await VerifyStepUpCancelAndTotpAsync(browser, clock);
    }

    private static async Task BindStubWebClientAsync(HttpClient browser, WebApplicationFactory<Host.Program> app)
    {
        const string nativeRedirect = "https://stub.sankrav.test/native/callback";
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-native", nativeRedirect, "openid", "st-bind", "nc-bind", pkce.Challenge));
        var stubBrowser = new StubOidcClient(browser);
        var (code, _) = await stubBrowser.ContinueAsAndAuthorizeAsync(authUrl, nativeRedirect);
        using var backchannel = app.CreateClient();
        var tok = await new StubOidcClient(backchannel).RedeemCodeAsync(
            new RedeemParams("stub-native", nativeRedirect, code, pkce.Verifier));
        Assert.Equal(HttpStatusCode.OK, tok.StatusCode);
    }

    private static async Task VerifySignInAuxHandlersAndResetAsync(
        HttpClient browser,
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        string email,
        StepClock clock)
    {
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);
        var siHtml = await (await browser.GetAsync("/Account/SignIn?complete=true")).Content.ReadAsStringAsync();
        var tok = StubOidcClient.ExtractAntiforgeryToken(siHtml);

        using var swForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = tok,
        });
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/SignIn?handler=Switch", swForm)).StatusCode);

        siHtml = await (await browser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        tok = StubOidcClient.ExtractAntiforgeryToken(siHtml);
        using var codeForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = tok,
            ["phone"] = "+12025550199",
        });
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/SignIn?handler=Code", codeForm)).StatusCode);

        clock.Advance(65);
        using var resetForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = tok,
            ["destination"] = email,
        });
        var resetResp = await browser.PostAsync("/Account/SignIn?handler=Reset", resetForm);
        Assert.Equal(HttpStatusCode.Redirect, resetResp.StatusCode);
        var vHtml = await (await browser.GetAsync(resetResp.Headers.Location)).Content.ReadAsStringAsync();
        var cid = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(vHtml, "id"));
        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        var link = await PortalMfaAndSecurityIntegrationTests.ReadChallengeLinkSecretAsync(hostCs, secrets, cid);

        using var applyReset = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(vHtml),
            ["id"] = cid.ToString(),
            ["purpose"] = "Reset",
            ["value"] = link,
            ["password"] = UpdatedPassword,
        });
        var resetDone = await browser.PostAsync("/Account/Verify", applyReset);
        Assert.Equal(HttpStatusCode.OK, resetDone.StatusCode);
    }

    private static async Task VerifyForgotPasswordPageAsync(HttpClient browser, string email)
    {
        var getResp = await browser.GetAsync("/Account/ForgotPassword");
        Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
        var html = await getResp.Content.ReadAsStringAsync();

        using var badForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["destination"] = "not-an-email",
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/ForgotPassword", badForm)).StatusCode);

        using var okForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["destination"] = email,
        });
        var postResp = await browser.PostAsync("/Account/ForgotPassword", okForm);
        Assert.Equal(HttpStatusCode.Redirect, postResp.StatusCode);
        Assert.StartsWith("/Account/Verify", postResp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private static async Task VerifyPersonalDetailsErrorsAndAddContactAsync(
        HttpClient browser,
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        string phone)
    {
        var pdHtml = await (await browser.GetAsync("/Account/PersonalDetails")).Content.ReadAsStringAsync();
        var token = StubOidcClient.ExtractAntiforgeryToken(pdHtml);

        // Invalid locale returns validation error on page.
        using var badProfile = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["displayName"] = "Valid Name",
            ["language"] = "xx-XX",
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/PersonalDetails?handler=Profile", badProfile)).StatusCode);

        // Add verified phone via PersonalDetails -> Verify -> updates current session cleanly.
        using var addForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["destination"] = phone,
        });
        var addResp = await browser.PostAsync("/Account/PersonalDetails?handler=AddContact", addForm);
        Assert.Equal(HttpStatusCode.Redirect, addResp.StatusCode);
        var verifyHtml = await (await browser.GetAsync(addResp.Headers.Location)).Content.ReadAsStringAsync();
        var cid = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(verifyHtml, "id"));
        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        var code = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, cid);

        using var confirmForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(verifyHtml),
            ["id"] = cid.ToString(),
            ["purpose"] = "Change",
            ["value"] = code,
        });
        var verified = await browser.PostAsync("/Account/Verify", confirmForm);
        Assert.Equal(HttpStatusCode.Redirect, verified.StatusCode);
        Assert.Contains("/Account/PersonalDetails", verified.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private static async Task VerifySecurityPasswordMfaAndMethodRemovalAsync(HttpClient browser, StepClock clock)
    {
        // Change password cleanly via Security page.
        var secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var pwForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
            ["newPassword"] = UpdatedPassword,
        });
        var pwResp = await browser.PostAsync("/Account/Security?handler=Password", pwForm);
        Assert.Equal(HttpStatusCode.Redirect, pwResp.StatusCode);
        Assert.Contains("password_saved", pwResp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // Enroll MFA: try wrong code first, then valid code -> regenerate recovery codes -> remove MFA.
        secHtml = await (await browser.GetAsync("/Account/Security?notice=password_saved")).Content.ReadAsStringAsync();
        using var beginForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var beginHtml = await (await browser.PostAsync("/Account/Security?handler=BeginMfa", beginForm)).Content.ReadAsStringAsync();
        var enrollToken = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(beginHtml, "enrollmentToken");
        var key = PortalMfaAndSecurityIntegrationTests.ExtractSetupKey(beginHtml);

        using var badCodeForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(beginHtml),
            ["enrollmentToken"] = enrollToken,
            ["code"] = "000000",
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/Security?handler=ConfirmMfa", badCodeForm)).StatusCode);

        using var okCodeForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(beginHtml),
            ["enrollmentToken"] = enrollToken,
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, clock.GetUtcNow()),
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/Security?handler=ConfirmMfa", okCodeForm)).StatusCode);

        // Regenerate recovery codes & remove authenticator via Security page.
        secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var regenForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var regenResp = await browser.PostAsync("/Account/Security?handler=RegenerateRecovery", regenForm);
        Assert.Equal(HttpStatusCode.OK, regenResp.StatusCode);
        Assert.Equal(10, PortalMfaAndSecurityIntegrationTests.ExtractRecoveryCodes(await regenResp.Content.ReadAsStringAsync()).Length);

        secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var rmMfaForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var rmMfaResp = await browser.PostAsync("/Account/Security?handler=RemoveMfa", rmMfaForm);
        Assert.Equal(HttpStatusCode.Redirect, rmMfaResp.StatusCode);

        // Remove password method (allowed because verified phone remains), then refuse invalid method kind.
        secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var rmPwForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
            ["methodKind"] = "password",
        });
        var rmPwResp = await browser.PostAsync("/Account/Security?handler=RemoveMethod", rmPwForm);
        Assert.Equal(HttpStatusCode.Redirect, rmPwResp.StatusCode);

        secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var badMethodForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
            ["methodKind"] = "invalid",
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/Security?handler=RemoveMethod", badMethodForm)).StatusCode);
    }

    private static async Task VerifyDevicesSignOutHereAndErrorsAsync(
        HttpClient browser,
        WebApplicationFactory<Host.Program> app,
        Guid actorId)
    {
        var devHtml = await (await browser.GetAsync("/Account/Devices")).Content.ReadAsStringAsync();
        Assert.Contains("Sankrav Stub Native", devHtml, StringComparison.Ordinal);
        var token = StubOidcClient.ExtractAntiforgeryToken(devHtml);

        // Unconfirmed SignOutEverywhere redirects back to focus confirmation checkbox.
        using var unconfForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["confirmed"] = "false",
        });
        var unconf = await browser.PostAsync("/Account/Devices?handler=SignOutEverywhere", unconfForm);
        Assert.Equal(HttpStatusCode.Redirect, unconf.StatusCode);
        Assert.Contains("focus=signout-all-confirm", unconf.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // Sign out non-existent device returns SessionNotFound error on page.
        using var missingForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["sessionId"] = "non-existent-sid",
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/Devices?handler=SignOutDevice", missingForm)).StatusCode);

        // SignOutHere ends this browser session cleanly.
        using var hereForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
        });
        var hereResp = await browser.PostAsync("/Account/Devices?handler=SignOutHere", hereForm);
        Assert.Equal(HttpStatusCode.Redirect, hereResp.StatusCode);
        Assert.StartsWith("/Account/SignIn", hereResp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // Direct store error paths (missing session upgrade, invalid profile).
        using var scope = app.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        Assert.Equal(
            Errors.Portal.SessionNotFound.Code,
            (await sessions.UpgradeSessionAssuranceAsync("missing-sid", actorId, 1, ["password"], default)).FirstError.Code);
        var portal = scope.ServiceProvider.GetRequiredService<IPortalOperations>();
        Assert.Equal(
            Errors.Portal.InvalidProfile.Code,
            (await portal.UpdateProfileAsync(new UpdateProfileCommand(actorId, "", null, null, "en-IN"), default)).FirstError.Code);
    }

    private static async Task VerifyStepUpCancelAndTotpAsync(HttpClient browser, StepClock clock)
    {
        // Enroll MFA first so step-up can also exercise TOTP verification!
        var secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var beginForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var beginHtml = await (await browser.PostAsync("/Account/Security?handler=BeginMfa", beginForm)).Content.ReadAsStringAsync();
        var key = PortalMfaAndSecurityIntegrationTests.ExtractSetupKey(beginHtml);
        using var confForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(beginHtml),
            ["enrollmentToken"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(beginHtml, "enrollmentToken"),
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, clock.GetUtcNow()),
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/Security?handler=ConfirmMfa", confForm)).StatusCode);

        // Advance past 5 min -> trigger step-up -> test Cancel then test TOTP step-up!
        secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        clock.Advance(360);
        using var regenForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var stepRedirect = await browser.PostAsync("/Account/Security?handler=RegenerateRecovery", regenForm);
        Assert.Equal(HttpStatusCode.Redirect, stepRedirect.StatusCode);
        var stepHtml = await (await browser.GetAsync(stepRedirect.Headers.Location)).Content.ReadAsStringAsync();
        var target = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(stepHtml, "target");

        using var cancelForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(stepHtml),
            ["mode"] = "stepup",
            ["target"] = target,
        });
        var cancelled = await browser.PostAsync("/Account/VerifyAdditional?handler=Cancel", cancelForm);
        Assert.Equal(HttpStatusCode.Redirect, cancelled.StatusCode);
        Assert.Equal("/Account/Security", cancelled.Headers.Location?.OriginalString);

        // Complete step-up using authenticator TOTP code.
        using var totpStepForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(stepHtml),
            ["mode"] = "stepup",
            ["target"] = target,
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, clock.GetUtcNow()),
        });
        var stepDone = await browser.PostAsync("/Account/VerifyAdditional?handler=Totp", totpStepForm);
        Assert.Equal(HttpStatusCode.Redirect, stepDone.StatusCode);
        var stepLoc = stepDone.Headers.Location?.OriginalString ?? string.Empty;
        Assert.Contains("/Account/Security?focus=mfa-regen-button", stepLoc, StringComparison.Ordinal);
    }
}
