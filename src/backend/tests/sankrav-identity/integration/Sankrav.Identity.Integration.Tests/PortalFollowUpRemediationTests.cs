using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PortalFollowUpRemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Password = "synthetic portal mfa phrase";
    private const string GarageRedirect = "https://garage.sankrav.test/api/identity/callback";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class FollowUpClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 19, 16, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private static (IdentityHostFactory Root, WebApplicationFactory<Host.Program> App, FollowUpClock Clock) CreateSut(
        ProvisionedDatabase db,
        string secretsPath)
    {
        var clock = new FollowUpClock();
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
    public async Task MfaLockout_SurvivesInterleavedPasswordSignIn_AndStepUpAcceptsRecoveryCode()
    {
        var secretsPath = Path.Combine(_tempDir, $"fu1-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string email = "mfa.interleave@sankrav.test";
        var actorId = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(
            app, db.HostRuntimeConnectionString, email, "Lockout User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);

        // Enroll MFA.
        var (setupKey, recoveryCodes) = await EnrollMfaAsync(browser, clock);

        // Must-Fix 1: 4 wrong TOTP codes -> valid password sign-in -> 5th wrong TOTP code MUST lock out!
        using var attacker = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var mfaHtml = await StartPasswordToMfaAsync(attacker, email);
        var token = StubOidcClient.ExtractAntiforgeryToken(mfaHtml);
        for (var i = 0; i < 4; i++)
        {
            using var bad = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = token,
                ["code"] = "000000",
            });
            var resp = await attacker.PostAsync("/Account/VerifyAdditional?handler=Totp", bad);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Contains("not valid", await resp.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
        }

        // Interleaved valid password sign-in MUST NOT reset the MFA failure counter!
        var mfaHtml2 = await StartPasswordToMfaAsync(attacker, email);
        using var fifthBad = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(mfaHtml2),
            ["code"] = "000000",
        });
        var fifthResp = await attacker.PostAsync("/Account/VerifyAdditional?handler=Totp", fifthBad);
        Assert.Equal(HttpStatusCode.OK, fifthResp.StatusCode);
        Assert.Contains("Too many incorrect verification codes", await fifthResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // Even a valid TOTP code is blocked during lockout.
        clock.Advance(TimeSpan.FromSeconds(30));
        using (var scope = app.Services.CreateScope())
        {
            var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
            var blocked = await mfa.VerifyTotpChallengeAsync(
                actorId,
                "password",
                PortalMfaAndSecurityIntegrationTests.GenerateTotp(setupKey, clock.GetUtcNow()),
                new RequestOrigin("portal", "chk"),
                default);
            Assert.Equal("Portal.MfaLockedOutUntil", blocked.FirstError.Code);
        }

        // Smaller issue: after lockout expires + > 5 min, step-up accepts a single-use recovery code so user can remove MFA.
        clock.Advance(TimeSpan.FromMinutes(10));
        await VerifyRecoveryCodeStepUpRemovesMfaAsync(browser, recoveryCodes[0]);
    }

    [Fact]
    public async Task PhoneSignUpResend_EmailSignUpNoFakeCountdown_AndSharedDeviceAddEmailSingleSignIn_Work()
    {
        var secretsPath = Path.Combine(_tempDir, $"fu2-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        var secrets = app.Services.GetRequiredService<AccountSecrets>();

        // Smaller issue: Email sign-up Verify page must NOT show countdown text without a button.
        using (var emailBrowser = OidcProtocolIntegrationTests.CreateBrowserClient(app))
        {
            var createHtml = await (await emailBrowser.GetAsync("/Account/Create")).Content.ReadAsStringAsync();
            using var createForm = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(createHtml),
                ["phone"] = "false",
                ["name"] = "Email Signup User",
                ["language"] = "en-IN",
                ["destination"] = "no.fake.resend@sankrav.test",
                ["password"] = Password,
                ["accepted"] = "true",
            });
            var post = await emailBrowser.PostAsync("/Account/Create", createForm);
            var verifyHtml = await (await emailBrowser.GetAsync(post.Headers.Location)).Content.ReadAsStringAsync();
            // Shows masked destination from protected state, with no fake countdown or resend button.
            Assert.Contains("n***d@sankrav.test", verifyHtml, StringComparison.Ordinal);
            Assert.DoesNotContain("id=\"resend-countdown\"", verifyHtml, StringComparison.Ordinal);
            Assert.DoesNotContain("id=\"resend-button\"", verifyHtml, StringComparison.Ordinal);
        }

        // Must-Fix 2: Phone sign-up Resend issues a real new SMS challenge and verifies cleanly!
        const string phone = "+12025550166";
        await VerifyPhoneSignUpResendAsync(app, db.HostRuntimeConnectionString, secrets, clock, phone);

        // Must-Fix 3: Shared-device phone-only user adds email -> goes straight to Garage callback (NO second sign-in!).
        clock.Advance(TimeSpan.FromSeconds(65));
        await VerifySharedDeviceAddEmailSingleSignInAsync(app, db.HostRuntimeConnectionString, secrets, clock, phone);
    }

    private static async Task<(string SetupKey, string[] RecoveryCodes)> EnrollMfaAsync(HttpClient browser, FollowUpClock clock)
    {
        var secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var beginForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var beginHtml = await (await browser.PostAsync("/Account/Security?handler=BeginMfa", beginForm)).Content.ReadAsStringAsync();
        var key = PortalMfaAndSecurityIntegrationTests.ExtractSetupKey(beginHtml);
        using var confirmForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(beginHtml),
            ["enrollmentToken"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(beginHtml, "enrollmentToken"),
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, clock.GetUtcNow()),
        });
        var confResp = await browser.PostAsync("/Account/Security?handler=ConfirmMfa", confirmForm);
        Assert.Equal(HttpStatusCode.OK, confResp.StatusCode);
        return (key, PortalMfaAndSecurityIntegrationTests.ExtractRecoveryCodes(await confResp.Content.ReadAsStringAsync()));
    }

    private static async Task<string> StartPasswordToMfaAsync(HttpClient browser, string email)
    {
        var siHtml = await (await browser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["identifier"] = email,
            ["password"] = Password,
        });
        var resp = await browser.PostAsync("/Account/SignIn", form);
        Assert.Equal(HttpStatusCode.Redirect, resp.StatusCode);
        Assert.StartsWith("/Account/VerifyAdditional", resp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
        return await (await browser.GetAsync(resp.Headers.Location)).Content.ReadAsStringAsync();
    }

    private static async Task VerifyRecoveryCodeStepUpRemovesMfaAsync(HttpClient browser, string recoveryCode)
    {
        var secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var rm1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var stepRedirect = await browser.PostAsync("/Account/Security?handler=RemoveMfa", rm1);
        Assert.Equal(HttpStatusCode.Redirect, stepRedirect.StatusCode);
        var stepHtml = await (await browser.GetAsync(stepRedirect.Headers.Location)).Content.ReadAsStringAsync();
        Assert.Contains("handler=Recovery", stepHtml, StringComparison.Ordinal);

        using var recForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(stepHtml),
            ["mode"] = "stepup",
            ["target"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(stepHtml, "target"),
            ["recoveryCode"] = recoveryCode,
        });
        var recResp = await browser.PostAsync("/Account/VerifyAdditional?handler=Recovery", recForm);
        Assert.Equal(HttpStatusCode.Redirect, recResp.StatusCode);
        Assert.StartsWith("/Account/Security", recResp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        secHtml = await (await browser.GetAsync(recResp.Headers.Location)).Content.ReadAsStringAsync();
        using var rm2 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var removed = await browser.PostAsync("/Account/Security?handler=RemoveMfa", rm2);
        Assert.Equal(HttpStatusCode.Redirect, removed.StatusCode);
        Assert.Contains("notice=mfa_removed", removed.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private static async Task VerifyPhoneSignUpResendAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        AccountSecrets secrets,
        FollowUpClock clock,
        string phone)
    {
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var createHtml = await (await browser.GetAsync("/Account/Create?phone=true")).Content.ReadAsStringAsync();
        using var createForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(createHtml),
            ["phone"] = "true",
            ["name"] = "Phone Resend User",
            ["language"] = "en-IN",
            ["destination"] = phone,
            ["accepted"] = "true",
        });
        var p1 = await browser.PostAsync("/Account/Create", createForm);
        Assert.Equal(HttpStatusCode.Redirect, p1.StatusCode);
        var v1Html = await (await browser.GetAsync(p1.Headers.Location)).Content.ReadAsStringAsync();
        var cid1 = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(v1Html, "id"));
        Assert.Contains("id=\"resend-button\"", v1Html, StringComparison.Ordinal);

        // Advance past cooldown and click Resend -> MUST issue a real new challenge with SMS delivery!
        clock.Advance(TimeSpan.FromSeconds(65));
        using var resendForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(v1Html),
            ["purpose"] = "Phone",
        });
        var r2 = await browser.PostAsync("/Account/Verify?handler=Resend", resendForm);
        Assert.Equal(HttpStatusCode.Redirect, r2.StatusCode);
        var v2Html = await (await browser.GetAsync(r2.Headers.Location)).Content.ReadAsStringAsync();
        var cid2 = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(v2Html, "id"));
        Assert.NotEqual(cid1, cid2);

        // Reading challenge code for cid2 proves a real account_delivery row was written!
        var otp2 = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, cid2);
        using var confirmForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(v2Html),
            ["id"] = cid2.ToString(),
            ["purpose"] = "Phone",
            ["value"] = otp2,
        });
        var done = await browser.PostAsync("/Account/Verify", confirmForm);
        Assert.Equal(HttpStatusCode.Redirect, done.StatusCode);
        Assert.Contains("complete=True", done.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private static async Task VerifySharedDeviceAddEmailSingleSignInAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        AccountSecrets secrets,
        FollowUpClock clock,
        string phone)
    {
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "garage-web-local", GarageRedirect, "openid email", "st-sh-add", "nc-sh-add", pkce.Challenge,
            ExtraQuery: "shared_device=true&required_verified_email=true"));
        var a1 = await browser.GetAsync(authUrl);
        Assert.StartsWith("/Account/SignIn", a1.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
        var siHtml = await (await browser.GetAsync(a1.Headers.Location)).Content.ReadAsStringAsync();

        // Sign in once via phone OTP in shared-device mode.
        using var phReq = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(siHtml, "returnUrl"),
            ["sharedDevice"] = "true",
            ["phone"] = phone,
        });
        var pResp = await browser.PostAsync("/Account/SignIn?handler=Code", phReq);
        var vHtml = await (await browser.GetAsync(pResp.Headers.Location)).Content.ReadAsStringAsync();
        var cid = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(vHtml, "id"));
        var otp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, cid);
        using var vForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(vHtml),
            ["id"] = cid.ToString(),
            ["purpose"] = "Phone",
            ["mode"] = "shared",
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(vHtml, "returnUrl"),
            ["value"] = otp,
        });
        var vDone = await browser.PostAsync("/Account/Verify", vForm);
        var a2 = await browser.GetAsync(vDone.Headers.Location);
        Assert.StartsWith("/Account/AddEmail", a2.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // Start AddEmail, test Resend on AddEmail, then verify -> MUST return directly to Garage callback!
        var aeHtml = await (await browser.GetAsync(a2.Headers.Location)).Content.ReadAsStringAsync();
        using var startAe = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(aeHtml),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(aeHtml, "returnUrl"),
            ["email"] = "shared.added@sankrav.test",
        });
        var aeSent = await browser.PostAsync("/Account/AddEmail?handler=Start", startAe);
        var aeCodeHtml = await (await browser.GetAsync(aeSent.Headers.Location)).Content.ReadAsStringAsync();
        Assert.Contains("id=\"resend-button\"", aeCodeHtml, StringComparison.Ordinal);

        clock.Advance(TimeSpan.FromSeconds(65));
        using var aeResend = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(aeCodeHtml),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(aeCodeHtml, "returnUrl"),
        });
        var aeResent = await browser.PostAsync("/Account/AddEmail?handler=Resend", aeResend);
        var aeCode2Html = await (await browser.GetAsync(aeResent.Headers.Location)).Content.ReadAsStringAsync();
        var aeCid2 = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(aeCode2Html, "challengeId"));
        var aeOtp2 = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, aeCid2);

        using var aeVerify = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(aeCode2Html),
            ["challengeId"] = aeCid2.ToString(),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(aeCode2Html, "returnUrl"),
            ["code"] = aeOtp2,
        });
        var aeDone = await browser.PostAsync("/Account/AddEmail?handler=Verify", aeVerify);
        Assert.StartsWith("/connect/authorize", aeDone.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // Resuming /connect/authorize MUST issue code directly to Garage (NOT redirect to /Account/SignIn again!).
        var finalAuth = await browser.GetAsync(aeDone.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, finalAuth.StatusCode);
        Assert.StartsWith(GarageRedirect + "?code=", finalAuth.Headers.Location?.AbsoluteUri ?? "", StringComparison.Ordinal);
    }

    private sealed record TestHarness(
        WebApplicationFactory<Host.Program> App, string HostCs, AccountSecrets Secrets, FollowUpClock Clock);

    [Fact]
    public async Task AddEmail_DoesNotBypassMaxAgeSharedDeviceOrPromptLogin()
    {
        var secretsPath = Path.Combine(_tempDir, $"fu3-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;
        var h = new TestHarness(app, db.HostRuntimeConnectionString, app.Services.GetRequiredService<AccountSecrets>(), clock);

        // 1. max_age=60 must STILL reject when user spends 150s verifying email (even after a real fresh sign-in!).
        await VerifyMaxAgeEnforcedAfterSlowAddEmailAsync(h, "+12025550151");

        // 2. Direct /Account/AddEmail link with a 2-min-old portal session MUST NOT bypass shared_device=true or prompt=login!
        await VerifyDirectAddEmailCannotBypassFreshSignInAsync(h, "+12025550152", "shared_device=true&required_verified_email=true");
        await VerifyDirectAddEmailCannotBypassFreshSignInAsync(h, "+12025550153", "prompt=login&required_verified_email=true");
    }

    private static async Task VerifyMaxAgeEnforcedAfterSlowAddEmailAsync(TestHarness h, string phone)
    {
        await EnrollPhoneAccountAsync(h, phone);
        h.Clock.Advance(TimeSpan.FromSeconds(65));
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(h.App);
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "garage-web-local", GarageRedirect, "openid email", "st-ma", "nc-ma", pkce.Challenge,
            ExtraQuery: "max_age=60&required_verified_email=true"));
        var a1 = await browser.GetAsync(authUrl);
        var siHtml = await (await browser.GetAsync(a1.Headers.Location)).Content.ReadAsStringAsync();
        var vDone = await SignInWithPhoneFromPageAsync(browser, h, siHtml, phone);
        var a2 = await browser.GetAsync(vDone.Headers.Location);
        Assert.StartsWith("/Account/AddEmail", a2.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // User takes 150 seconds (> max_age=60) to verify email -> /connect/authorize MUST require a fresh sign-in!
        var aeDone = await CompleteAddEmailWithDelayAsync(browser, h, a2.Headers.Location!, "slow.ma@sankrav.test", 150);
        var resumed = await browser.GetAsync(aeDone.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, resumed.StatusCode);
        Assert.StartsWith("/Account/SignIn", resumed.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private static async Task VerifyDirectAddEmailCannotBypassFreshSignInAsync(TestHarness h, string phone, string extra)
    {
        await EnrollPhoneAccountAsync(h, phone);
        h.Clock.Advance(TimeSpan.FromSeconds(65));
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(h.App);
        var siHtml = await (await browser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        await SignInWithPhoneFromPageAsync(browser, h, siHtml, phone);

        // 2-minute-old portal session opens /Account/AddEmail directly with a hand-crafted shared_device / prompt=login returnUrl.
        h.Clock.Advance(TimeSpan.FromMinutes(2));
        var pkce = StubOidcClient.CreatePkce();
        var craftedAuthorize = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "garage-web-local", GarageRedirect, "openid email", "st-craft", "nc-craft", pkce.Challenge, ExtraQuery: extra));
        var directAddUrl = new Uri("/Account/AddEmail?returnUrl=" + Uri.EscapeDataString(craftedAuthorize), UriKind.Relative);

        var aeDone = await CompleteAddEmailWithDelayAsync(browser, h, directAddUrl, $"direct.{phone[^4..]}@sankrav.test", 0);
        var resumed = await browser.GetAsync(aeDone.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, resumed.StatusCode);
        Assert.StartsWith("/Account/SignIn", resumed.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private static async Task EnrollPhoneAccountAsync(TestHarness h, string phone)
    {
        using var scope = h.App.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var origin = new RequestOrigin("portal", "enr-fu3");
        var id = (await accounts.RequestAsync(
            new ProofRequest(ProofPurpose.Phone, phone, origin, new Registration("Phone User", "en-IN", true)), default)).Value;
        var otp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(h.HostCs, h.Secrets, id);
        Assert.False((await accounts.VerifyAsync(new Proof(id, ProofPurpose.Phone, otp), origin, default)).IsError);
    }

    private static async Task<HttpResponseMessage> SignInWithPhoneFromPageAsync(
        HttpClient browser, TestHarness h, string siHtml, string phone)
    {
        var fields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["phone"] = phone,
        };
        if (siHtml.Contains("name=\"returnUrl\"", StringComparison.Ordinal))
        {
            fields["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(siHtml, "returnUrl");
        }

        using var req = new FormUrlEncodedContent(fields);
        var pResp = await browser.PostAsync("/Account/SignIn?handler=Code", req);
        var vHtml = await (await browser.GetAsync(pResp.Headers.Location)).Content.ReadAsStringAsync();
        var cid = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(vHtml, "id"));
        var otp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(h.HostCs, h.Secrets, cid);
        var vFields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(vHtml),
            ["id"] = cid.ToString(),
            ["purpose"] = "Phone",
            ["value"] = otp,
        };
        if (vHtml.Contains("name=\"returnUrl\"", StringComparison.Ordinal))
        {
            vFields["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(vHtml, "returnUrl");
        }

        using var vForm = new FormUrlEncodedContent(vFields);
        return await browser.PostAsync("/Account/Verify", vForm);
    }

    private static async Task<HttpResponseMessage> CompleteAddEmailWithDelayAsync(
        HttpClient browser, TestHarness h, Uri addEmailUrl, string email, int delaySeconds)
    {
        var aeHtml = await (await browser.GetAsync(addEmailUrl)).Content.ReadAsStringAsync();
        using var startAe = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(aeHtml),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(aeHtml, "returnUrl"),
            ["email"] = email,
        });
        var aeSent = await browser.PostAsync("/Account/AddEmail?handler=Start", startAe);
        var aeCodeHtml = await (await browser.GetAsync(aeSent.Headers.Location)).Content.ReadAsStringAsync();
        var aeCid = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(aeCodeHtml, "challengeId"));
        var aeOtp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(h.HostCs, h.Secrets, aeCid);
        if (delaySeconds > 0)
        {
            h.Clock.Advance(TimeSpan.FromSeconds(delaySeconds));
        }

        using var aeVerify = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(aeCodeHtml),
            ["challengeId"] = aeCid.ToString(),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(aeCodeHtml, "returnUrl"),
            ["code"] = aeOtp,
        });
        var aeDone = await browser.PostAsync("/Account/AddEmail?handler=Verify", aeVerify);
        Assert.StartsWith("/connect/authorize", aeDone.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
        return aeDone;
    }
}
