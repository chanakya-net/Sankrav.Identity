using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PortalReviewRemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Password = "synthetic portal mfa phrase";
    private const string NewPassword = "updated review remediation phrase";
    private const string GarageRedirect = "https://garage.sankrav.test/api/identity/callback";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class MutableClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private static (IdentityHostFactory Root, WebApplicationFactory<Host.Program> App, MutableClock Clock) CreateSut(
        ProvisionedDatabase db,
        string secretsPath)
    {
        var clock = new MutableClock();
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
    public async Task MfaSecurityRemediations_BlockPasswordOnlyRemovalLockoutBruteForceRevokePendingAndSendSpecificNotices()
    {
        var secretsPath = Path.Combine(_tempDir, $"rem1-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string email = "mfa.rem@sankrav.test";
        var actorId = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, db.HostRuntimeConnectionString, email, "Rem User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);

        // Enroll MFA and verify specific 'factor_added' notice (#9).
        var (setupKey, recoveryCodes) = await EnrollMfaAsync(browser, clock);
        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        var addedBodies = await ReadAllDeliveryBodiesAsync(db.HostRuntimeConnectionString, secrets, actorId);
        Assert.Contains(addedBodies, b => b.Contains("authenticator app was added", StringComparison.OrdinalIgnoreCase));

        // #1: Two hours later, password-only step-up MUST NOT allow removing MFA.
        clock.Advance(TimeSpan.FromHours(2));
        var secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var rm1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var stepRedirect = await browser.PostAsync("/Account/Security?handler=RemoveMfa", rm1);
        Assert.Equal(HttpStatusCode.Redirect, stepRedirect.StatusCode);
        var stepHtml = await (await browser.GetAsync(stepRedirect.Headers.Location)).Content.ReadAsStringAsync();
        Assert.DoesNotContain("handler=StepUpPassword", stepHtml, StringComparison.Ordinal);

        // Even a forged direct POST to StepUpPassword strips MFA amr and cannot remove MFA.
        var target = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(stepHtml, "target");
        using var forgedPw = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(stepHtml),
            ["mode"] = "stepup",
            ["target"] = target,
            ["identifier"] = email,
            ["password"] = Password,
        });
        var forgedPost = await browser.PostAsync("/Account/VerifyAdditional?handler=StepUpPassword", forgedPw);
        Assert.Equal(HttpStatusCode.Redirect, forgedPost.StatusCode);

        secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var rm2 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var stillBlocked = await browser.PostAsync("/Account/Security?handler=RemoveMfa", rm2);
        Assert.Equal(HttpStatusCode.Redirect, stillBlocked.StatusCode);
        var blockedLoc = stillBlocked.Headers.Location?.OriginalString ?? "";
        Assert.StartsWith("/Account/VerifyAdditional?mode=stepup", blockedLoc, StringComparison.Ordinal);

        // #5 + #8: Pending MFA cookie is invalidated by password reset, and 5 bad TOTP codes trigger lockout.
        var ctx = new MfaTestCtx(app, db.HostRuntimeConnectionString, clock, email, setupKey, recoveryCodes[0], actorId);
        await VerifyLockoutAndRecoveryNoticeAsync(ctx);
        await VerifyPendingMfaInvalidatedByResetAsync(ctx);

        // Fresh TOTP step-up succeeds and sends specific 'factor_removed' notice (#9) + renders confirmation banner.
        clock.Advance(TimeSpan.FromMinutes(10));
        await VerifyFreshTotpRemovesMfaWithNoticeAndBannerAsync(browser, secrets, ctx);
    }

    private sealed record MfaTestCtx(
        WebApplicationFactory<Host.Program> App, string HostCs, MutableClock Clock,
        string Email, string SetupKey, string RecoveryCode, Guid ActorId);

    [Fact]
    public async Task PhoneOnlyAddEmailStepUpRememberedRenewalLocalizationResendAndSpoofGuards_WorkEndToEnd()
    {
        var secretsPath = Path.Combine(_tempDir, $"rem2-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        // #2, #3, #4 + phone remember mode: New phone-only user authorizes Garage (requires email) -> lands on AddEmail!
        const string phone = "+12025550177";
        await VerifyNewPhoneUserAddEmailAndPhoneStepUpAsync(app, db.HostRuntimeConnectionString, clock, phone);

        // #6: Remembered session cookie renews at day 10, stays valid at day 20 (> 14d), expires after day 90.
        await VerifyRememberedCookieRenewalAsync(app, db.HostRuntimeConnectionString, clock);

        // #7, #10, #11, #12 + pending spoof guard.
        await VerifyTamilResetLocalizationResendAndPendingGuardAsync(app, db.HostRuntimeConnectionString, clock);
    }

    private static async Task<(string SetupKey, string[] RecoveryCodes)> EnrollMfaAsync(HttpClient browser, MutableClock clock)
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

    private static async Task VerifyLockoutAndRecoveryNoticeAsync(MfaTestCtx c)
    {
        // #8: 5 consecutive invalid TOTP codes lock out MFA verification.
        using (var scope = c.App.Services.CreateScope())
        {
            var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
            var origin = new RequestOrigin("portal", "lockout-net");
            for (var i = 0; i < 4; i++)
            {
                var bad = await mfa.VerifyTotpChallengeAsync(c.ActorId, "password", "000000", origin, default);
                Assert.Equal(Errors.Portal.InvalidMfaCode.Code, bad.FirstError.Code);
            }

            var fifth = await mfa.VerifyTotpChallengeAsync(c.ActorId, "password", "000000", origin, default);
            Assert.Equal("Portal.MfaLockedOutUntil", fifth.FirstError.Code);

            c.Clock.Advance(TimeSpan.FromSeconds(30));
            var blockedValid = await mfa.VerifyTotpChallengeAsync(
                c.ActorId, "password",
                PortalMfaAndSecurityIntegrationTests.GenerateTotp(c.SetupKey, c.Clock.GetUtcNow()), origin, default);
            Assert.Equal("Portal.MfaLockedOutUntil", blockedValid.FirstError.Code);
        }

        // Advance past 5-min lockout -> use recovery code -> verify specific 'recovery_used' notice (#9).
        c.Clock.Advance(TimeSpan.FromMinutes(6));
        using (var scope = c.App.Services.CreateScope())
        {
            var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
            var rec = await mfa.VerifyRecoveryCodeAsync(
                c.ActorId, "password", c.RecoveryCode, new RequestOrigin("portal", "rec-net"), default);
            Assert.False(rec.IsError);
        }

        var secrets = c.App.Services.GetRequiredService<AccountSecrets>();
        var bodies = await ReadAllDeliveryBodiesAsync(c.HostCs, secrets, c.ActorId);
        Assert.Contains(bodies, b => b.Contains("recovery code was used", StringComparison.OrdinalIgnoreCase));
    }

    private static async Task VerifyPendingMfaInvalidatedByResetAsync(MfaTestCtx c)
    {
        // #5: Start MFA sign-in (sets __Host-sankrav-mfa at old revision), then reset password -> pending MFA must fail.
        var secrets = c.App.Services.GetRequiredService<AccountSecrets>();
        using var pendingBrowser = OidcProtocolIntegrationTests.CreateBrowserClient(c.App);
        var siHtml = await (await pendingBrowser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        using var f1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["identifier"] = c.Email,
            ["password"] = Password,
        });
        var r1 = await pendingBrowser.PostAsync("/Account/SignIn", f1);
        Assert.StartsWith("/Account/VerifyAdditional", r1.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
        var mfaHtml = await (await pendingBrowser.GetAsync(r1.Headers.Location)).Content.ReadAsStringAsync();

        using (var scope = c.App.Services.CreateScope())
        {
            var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
            var origin = new RequestOrigin("portal", "rst-net");
            var cid = (await accounts.RequestAsync(new ProofRequest(ProofPurpose.Reset, c.Email, origin), default)).Value;
            var link = await PortalMfaAndSecurityIntegrationTests.ReadChallengeLinkSecretAsync(c.HostCs, secrets, cid);
            var rst = await accounts.ResetAsync(new Proof(cid, ProofPurpose.Reset, link), NewPassword, origin, default);
            Assert.False(rst.IsError);
        }

        c.Clock.Advance(TimeSpan.FromSeconds(30));
        using var totpPost = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(mfaHtml),
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(c.SetupKey, c.Clock.GetUtcNow()),
        });
        var staleMfa = await pendingBrowser.PostAsync("/Account/VerifyAdditional?handler=Totp", totpPost);
        Assert.Equal(HttpStatusCode.Redirect, staleMfa.StatusCode);
        Assert.StartsWith("/Account/SignIn", staleMfa.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    private static async Task VerifyFreshTotpRemovesMfaWithNoticeAndBannerAsync(
        HttpClient browser,
        AccountSecrets secrets,
        MfaTestCtx c)
    {
        // Re-sign in cleanly with NewPassword + TOTP, then remove authenticator via Security page.
        var siHtml = await (await browser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        using var f1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["identifier"] = c.Email,
            ["password"] = NewPassword,
        });
        var r1 = await browser.PostAsync("/Account/SignIn", f1);
        var mfaHtml = await (await browser.GetAsync(r1.Headers.Location)).Content.ReadAsStringAsync();
        c.Clock.Advance(TimeSpan.FromSeconds(30));
        using var f2 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(mfaHtml),
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(c.SetupKey, c.Clock.GetUtcNow()),
        });
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/VerifyAdditional?handler=Totp", f2)).StatusCode);

        var secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();
        using var rmForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        var rmResp = await browser.PostAsync("/Account/Security?handler=RemoveMfa", rmForm);
        Assert.Equal(HttpStatusCode.Redirect, rmResp.StatusCode);
        var afterHtml = await (await browser.GetAsync(rmResp.Headers.Location)).Content.ReadAsStringAsync();
        Assert.Contains("Authenticator app removed", afterHtml, StringComparison.Ordinal);

        var bodies = await ReadAllDeliveryBodiesAsync(c.HostCs, secrets, c.ActorId);
        Assert.Contains(bodies, b => b.Contains("authenticator app was removed", StringComparison.OrdinalIgnoreCase));
    }

    private static async Task VerifyNewPhoneUserAddEmailAndPhoneStepUpAsync(
        WebApplicationFactory<Host.Program> app, string hostCs, MutableClock clock, string phone)
    {
        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        using (var scope = app.Services.CreateScope())
        {
            var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
            var origin = new RequestOrigin("portal", "ph-enr");
            var id = (await accounts.RequestAsync(
                new ProofRequest(ProofPurpose.Phone, phone, origin, new Registration("Phone Only User", "en-IN", true)),
                default)).Value;
            var code = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, id);
            Assert.False((await accounts.VerifyAsync(new Proof(id, ProofPurpose.Phone, code), origin, default)).IsError);
        }

        // #2: Unauthenticated phone-only user starts Garage authorize (required_verified_email=true).
        clock.Advance(TimeSpan.FromSeconds(65));
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var pkce = StubOidcClient.CreatePkce();
        var authUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "garage-web-local", GarageRedirect, "openid email", "st-ph", "nc-ph", pkce.Challenge,
            ExtraQuery: "required_verified_email=true"));
        var a1 = await browser.GetAsync(authUrl);
        Assert.StartsWith("/Account/SignIn", a1.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
        var siHtml = await (await browser.GetAsync(a1.Headers.Location)).Content.ReadAsStringAsync();

        // Sign in with phone + remember=true -> Verify -> redirected back to /connect/authorize -> /Account/AddEmail!
        using var phoneReq = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(siHtml, "returnUrl"),
            ["phone"] = phone,
            ["remember"] = "true",
        });
        var pResp = await browser.PostAsync("/Account/SignIn?handler=Code", phoneReq);
        var vHtml = await (await browser.GetAsync(pResp.Headers.Location)).Content.ReadAsStringAsync();
        Assert.Contains("id=\"resend-button\"", vHtml, StringComparison.Ordinal);
        var cid = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(vHtml, "id"));
        var otp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, cid);
        using var vForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(vHtml),
            ["id"] = cid.ToString(),
            ["purpose"] = "Phone",
            ["mode"] = "remembered",
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(vHtml, "returnUrl"),
            ["value"] = otp,
        });
        var vPost = await browser.PostAsync("/Account/Verify", vForm);
        Assert.StartsWith("/connect/authorize", vPost.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        var a2 = await browser.GetAsync(vPost.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, a2.StatusCode);
        var addEmailLocation = a2.Headers.Location!;
        Assert.StartsWith("/Account/AddEmail", addEmailLocation.OriginalString, StringComparison.Ordinal);

        await CompletePhoneStepUpForAddEmailAsync(browser, hostCs, secrets, clock, addEmailLocation);
    }

    private static async Task CompletePhoneStepUpForAddEmailAsync(
        HttpClient browser, string hostCs, AccountSecrets secrets, MutableClock clock, Uri addEmailLocation)
    {
        // #3 + #4: Wait > 5 minutes -> AddEmail triggers step-up -> Phone-only user completes Phone OTP step-up!
        clock.Advance(TimeSpan.FromMinutes(6));
        var staleAdd = await browser.GetAsync(addEmailLocation);
        Assert.Equal(HttpStatusCode.Redirect, staleAdd.StatusCode);
        var stepLoc = staleAdd.Headers.Location?.OriginalString ?? "";
        Assert.StartsWith("/Account/VerifyAdditional?mode=stepup", stepLoc, StringComparison.Ordinal);

        var stepHtml = await (await browser.GetAsync(staleAdd.Headers.Location)).Content.ReadAsStringAsync();
        Assert.DoesNotContain("handler=StepUpPassword", stepHtml, StringComparison.Ordinal);
        Assert.Contains("handler=StepUpSendPhone", stepHtml, StringComparison.Ordinal);

        using var sendOtp = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(stepHtml),
            ["mode"] = "stepup",
            ["target"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(stepHtml, "target"),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(stepHtml, "returnUrl"),
        });
        var sentResp = await browser.PostAsync("/Account/VerifyAdditional?handler=StepUpSendPhone", sendOtp);
        var enterHtml = await (await browser.GetAsync(sentResp.Headers.Location)).Content.ReadAsStringAsync();
        var stepCid = Guid.Parse(PortalMfaAndSecurityIntegrationTests.ExtractInputValue(enterHtml, "challengeId"));
        var stepOtp = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, stepCid);

        using var verifyStepOtp = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(enterHtml),
            ["mode"] = "stepup",
            ["target"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(enterHtml, "target"),
            ["returnUrl"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(enterHtml, "returnUrl"),
            ["challengeId"] = stepCid.ToString(),
            ["code"] = stepOtp,
        });
        var stepDone = await browser.PostAsync("/Account/VerifyAdditional?handler=StepUpVerifyPhone", verifyStepOtp);
        Assert.Equal(HttpStatusCode.Redirect, stepDone.StatusCode);
        var resumedAddEmail = stepDone.Headers.Location?.OriginalString ?? "";
        Assert.StartsWith("/Account/AddEmail?", resumedAddEmail, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(resumedAddEmail)).StatusCode);
    }

    private static async Task VerifyRememberedCookieRenewalAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        MutableClock clock)
    {
        const string email = "remember.renew@sankrav.test";
        await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(app, hostCs, email, "Remembered User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password, remember: true);

        // Day 10: active visit renews the remembered cookie past the original 14-day window!
        clock.Advance(TimeSpan.FromDays(10));
        var day10 = await browser.GetAsync("/Account");
        Assert.Equal(HttpStatusCode.OK, day10.StatusCode);
        Assert.True(
            day10.Headers.TryGetValues("Set-Cookie", out var renewed)
            && renewed.Any(c => c.Contains("__Host-sankrav-id=", StringComparison.Ordinal)));

        // Day 20 (> original 14 days, < 10+14 = 24 days): MUST still be authenticated!
        clock.Advance(TimeSpan.FromDays(10));
        var day20 = await browser.GetAsync("/Account");
        Assert.Equal(HttpStatusCode.OK, day20.StatusCode);

        // Day 92 (> 90-day absolute cap): MUST be signed out!
        clock.Advance(TimeSpan.FromDays(72));
        var day92 = await browser.GetAsync("/Account");
        Assert.Equal(HttpStatusCode.Redirect, day92.StatusCode);
    }

    private static async Task VerifyTamilResetLocalizationResendAndPendingGuardAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        MutableClock clock)
    {
        const string email = "tamil.user@sankrav.test";
        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        Guid actorId;
        using (var scope = app.Services.CreateScope())
        {
            var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
            var origin = new RequestOrigin("portal", "ta-enr");
            var id = (await accounts.RequestAsync(
                new ProofRequest(ProofPurpose.Enrollment, email, origin, new Registration("தமிழ் பயனர்", "ta-IN", true), Password),
                default)).Value;
            var code = await PortalMfaAndSecurityIntegrationTests.ReadChallengeCodeAsync(hostCs, secrets, id);
            actorId = (await accounts.VerifyAsync(new Proof(id, ProofPurpose.Enrollment, code), origin, default)).Value.Actor;
        }

        // #7: Reset email for Tamil account must be in Tamil (not English).
        clock.Advance(TimeSpan.FromSeconds(65));
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var fpHtml = await (await browser.GetAsync("/Account/ForgotPassword?lang=ta-IN")).Content.ReadAsStringAsync();
        using var fpForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(fpHtml),
            ["destination"] = email,
        });
        var fpResp = await browser.PostAsync("/Account/ForgotPassword", fpForm);
        Assert.Equal(HttpStatusCode.Redirect, fpResp.StatusCode);
        var vHtml = await (await browser.GetAsync(fpResp.Headers.Location)).Content.ReadAsStringAsync();
        Assert.Contains("id=\"resend-button\"", vHtml, StringComparison.Ordinal);
        Assert.Contains("data-link-enrollment=", vHtml, StringComparison.Ordinal);

        var resetBodies = await ReadAllDeliveryBodiesAsync(hostCs, secrets, actorId);
        Assert.Contains(resetBodies, b => b.Contains("கடவுச்சொல் மீட்டமைப்பு", StringComparison.Ordinal));

        // #10: Resend works after cooldown!
        clock.Advance(TimeSpan.FromSeconds(65));
        using var resendForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(vHtml),
            ["purpose"] = "Reset",
        });
        var resent = await browser.PostAsync("/Account/Verify?handler=Resend", resendForm);
        Assert.Equal(HttpStatusCode.Redirect, resent.StatusCode);
        Assert.StartsWith("/Account/Verify?", resent.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        // #12: Tamil error message on bad sign-in + Tamil table headers/labels on Security.
        var siHtml = await (await browser.GetAsync("/Account/SignIn?lang=ta-IN")).Content.ReadAsStringAsync();
        using var badSignIn = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["identifier"] = email,
            ["password"] = "wrong-password-123",
        });
        var errHtml = WebUtility.HtmlDecode(await (await browser.PostAsync("/Account/SignIn", badSignIn)).Content.ReadAsStringAsync());
        Assert.Contains("உள்நுழைய முடியவில்லை", errHtml, StringComparison.Ordinal);

        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);
        var secTa = WebUtility.HtmlDecode(await (await browser.GetAsync("/Account/Security?lang=ta-IN")).Content.ReadAsStringAsync());
        Assert.Contains("<th scope=\"col\">முறை</th>", secTa, StringComparison.Ordinal);
        Assert.Contains("மின்னஞ்சல்", secTa, StringComparison.Ordinal);

        // Pending URL spoof guard: untrusted text in ?pending= MUST NOT be echoed!
        var spoofUrl = "/Account/SignIn?signedOutAll=true&pending=Call+scammer+555,stub-web";
        var spoofed = await (await browser.GetAsync(spoofUrl)).Content.ReadAsStringAsync();
        Assert.DoesNotContain("Call scammer 555", spoofed, StringComparison.Ordinal);
        Assert.Contains("Sankrav Stub Web", spoofed, StringComparison.Ordinal);
    }

    private static async Task<string[]> ReadAllDeliveryBodiesAsync(string hostCs, AccountSecrets secrets, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT payload FROM public.account_delivery WHERE actor=@a ORDER BY due", conn);
        cmd.Parameters.AddWithValue("a", actorId);
        var list = new List<string>();
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
        {
            list.Add(secrets.Open(r.GetFieldValue<byte[]>(0)).Body);
        }

        return [.. list];
    }
}
