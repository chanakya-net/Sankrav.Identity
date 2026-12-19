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
public sealed class PortalHardeningRemediationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Password = "synthetic portal mfa phrase";
    private const string ResetPassword = "reset hardening mfa phrase";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class HardeningClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 19, 18, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private static (IdentityHostFactory Root, WebApplicationFactory<Host.Program> App, HardeningClock Clock) CreateSut(
        ProvisionedDatabase db,
        string secretsPath)
    {
        var clock = new HardeningClock();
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
    public async Task PasswordResetPreservesMfaLockoutWithDeadline_SharedDeviceHidesResend_SpoofAndMissingSessionRejected()
    {
        var secretsPath = Path.Combine(_tempDir, $"hrd-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        const string email = "hardening.mfa@sankrav.test";
        var actorId = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(
            app, db.HostRuntimeConnectionString, email, "Hardening User");
        // Advance past enrollment send cooldown so password reset can be requested immediately during lockout.
        clock.Advance(TimeSpan.FromSeconds(65));

        // 1. Password reset MUST NOT clear MFA lockout, and lockout message shows actual UTC deadline.
        await VerifyPasswordResetPreservesMfaLockoutAndShowsDeadlineAsync(
            app, db.HostRuntimeConnectionString, secrets, clock, email, actorId);

        // 2. Shared device phone sign-in never persists resend state or reveals prior user's masked phone.
        await VerifySharedDeviceDoesNotPersistResendStateAsync(app, clock);

        // 3. Crafted ?masked= on Verify/AddEmail and ?pending= on Devices never echo untrusted text,
        //    and deleting the durable session row immediately rejects the cookie.
        await VerifyQuerySpoofGuardsAndDeletedSessionRejectionAsync(
            app, db.DeployerConnectionString, clock, email, actorId);
    }

    private static async Task<string> EnrollMfaForHardeningAsync(
        WebApplicationFactory<Host.Program> app,
        HardeningClock clock,
        string email)
    {
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, Password);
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
        return key;
    }

    private static async Task VerifyPasswordResetPreservesMfaLockoutAndShowsDeadlineAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        AccountSecrets secrets,
        HardeningClock clock,
        string email,
        Guid actorId)
    {
        var key = await EnrollMfaForHardeningAsync(app, clock, email);

        // Trigger MFA lockout with 5 wrong codes -> error contains exact UTC deadline (18:05 UTC).
        using (var scope = app.Services.CreateScope())
        {
            var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
            var origin = new RequestOrigin("portal", "hrd-lock");
            for (var i = 0; i < 4; i++)
            {
                Assert.Equal(
                    Errors.Portal.InvalidMfaCode.Code,
                    (await mfa.VerifyTotpChallengeAsync(actorId, "password", "000000", origin, default)).FirstError.Code);
            }

            var fifth = await mfa.VerifyTotpChallengeAsync(actorId, "password", "000000", origin, default);
            Assert.Equal("Portal.MfaLockedOutUntil", fifth.FirstError.Code);
            Assert.Contains("2026-12-19 23:36 IST", fifth.FirstError.Description, StringComparison.Ordinal);

            // Reset password while MFA is enabled -> MUST NOT clear MFA lockout!
            var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
            var cid = (await accounts.RequestAsync(new ProofRequest(ProofPurpose.Reset, email, origin), default)).Value;
            var link = await PortalMfaAndSecurityIntegrationTests.ReadChallengeLinkSecretAsync(hostCs, secrets, cid);
            Assert.False((await accounts.ResetAsync(new Proof(cid, ProofPurpose.Reset, link), ResetPassword, origin, default)).IsError);

            // Immediately after password reset, MFA MUST STILL be locked out with the same IST deadline!
            var stillLocked = await mfa.VerifyTotpChallengeAsync(
                actorId,
                "password",
                PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, clock.GetUtcNow()),
                origin,
                default);
            Assert.Equal("Portal.MfaLockedOutUntil", stillLocked.FirstError.Code);
            Assert.Contains("2026-12-19 23:36 IST", stillLocked.FirstError.Description, StringComparison.Ordinal);
        }

        // Advance past lockout and remove MFA so later sign-in test is clean.
        clock.Advance(TimeSpan.FromMinutes(10));
        using (var scope = app.Services.CreateScope())
        {
            var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
            var ok = await mfa.VerifyTotpChallengeAsync(
                actorId,
                "password",
                PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, clock.GetUtcNow()),
                new RequestOrigin("portal", "hrd-ok"),
                default);
            Assert.False(ok.IsError);
            Assert.False((await mfa.RemoveAuthenticatorAsync(actorId, ok.Value.SecurityRevision, default)).IsError);
        }
    }

    private static async Task VerifySharedDeviceDoesNotPersistResendStateAsync(
        WebApplicationFactory<Host.Program> app,
        HardeningClock clock)
    {
        using var sharedBrowser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var siHtml = await (await sharedBrowser.GetAsync("/Account/SignIn?shared=true")).Content.ReadAsStringAsync();
        using var phoneForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(siHtml),
            ["sharedDevice"] = "true",
            ["phone"] = "+12025550191",
        });
        var postResp = await sharedBrowser.PostAsync("/Account/SignIn?handler=Code", phoneForm);
        Assert.Equal(HttpStatusCode.Redirect, postResp.StatusCode);
        var verifyHtml = await (await sharedBrowser.GetAsync(postResp.Headers.Location)).Content.ReadAsStringAsync();

        // No resend button and no masked phone persisted in shared-device mode!
        Assert.DoesNotContain("id=\"resend-button\"", verifyHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("0191", verifyHtml, StringComparison.Ordinal);

        // Even attempting direct POST to Resend fails cleanly without revealing or sending to previous user's phone,
        // and preserves the code entry form with the original challenge id!
        var origId = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(verifyHtml, "id");
        clock.Advance(TimeSpan.FromSeconds(65));
        using var resendAttempt = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(verifyHtml),
            ["id"] = origId,
            ["purpose"] = "Phone",
        });
        var resendResp = await sharedBrowser.PostAsync("/Account/Verify?handler=Resend", resendAttempt);
        Assert.Equal(HttpStatusCode.OK, resendResp.StatusCode);
        var failedResendHtml = await resendResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("0191", failedResendHtml, StringComparison.Ordinal);
        Assert.Equal(origId, PortalMfaAndSecurityIntegrationTests.ExtractInputValue(failedResendHtml, "id"));
    }

    private static async Task VerifyQuerySpoofGuardsAndDeletedSessionRejectionAsync(
        WebApplicationFactory<Host.Program> app,
        string deployerCs,
        HardeningClock clock,
        string email,
        Guid actorId)
    {
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);

        // Crafted ?masked= on /Account/Verify MUST NOT be echoed!
        var vSpoof = await (await browser.GetAsync(
            $"/Account/Verify?id={Guid.NewGuid()}&purpose=Phone&masked=Call+scammer+555")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("Call scammer 555", vSpoof, StringComparison.Ordinal);

        // Sign in and check crafted ?masked= on /Account/AddEmail and ?pending= on /Account/Devices.
        clock.Advance(TimeSpan.FromSeconds(5));
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, email, ResetPassword);

        var devSpoof = await (await browser.GetAsync(
            "/Account/Devices?pending=Call+scammer+555,stub-web")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("Call scammer 555", devSpoof, StringComparison.Ordinal);
        Assert.Contains("Sankrav Stub Web", devSpoof, StringComparison.Ordinal);

        var aeSpoof = await (await browser.GetAsync(
            $"/Account/AddEmail?challengeId={Guid.NewGuid()}&masked=Call+scammer+555")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("Call scammer 555", aeSpoof, StringComparison.Ordinal);

        // Optional hardening: deleting the durable session row immediately invalidates the auth cookie!
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Account")).StatusCode);
        await using (var conn = new NpgsqlConnection(deployerCs))
        {
            await conn.OpenAsync();
            await using var del = new NpgsqlCommand("DELETE FROM public.identity_provider_sessions WHERE actor=@a", conn);
            del.Parameters.AddWithValue("a", actorId);
            Assert.True(await del.ExecuteNonQueryAsync() >= 1);
        }

        var afterDelete = await browser.GetAsync("/Account");
        Assert.Equal(HttpStatusCode.Redirect, afterDelete.StatusCode);
        Assert.StartsWith("/Account/SignIn", afterDelete.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public async Task PasswordLockoutAndMfaLockoutAreIndependent_WrongPasswordsCannotDoSLockMfaOwnerAfterReset()
    {
        var secretsPath = Path.Combine(_tempDir, $"sep-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        var secrets = app.Services.GetRequiredService<AccountSecrets>();
        const string email = "separate.lockout@sankrav.test";
        var actorId = await PortalMfaAndSecurityIntegrationTests.EnrollUserAsync(
            app, db.HostRuntimeConnectionString, email, "Separate Lockout User");
        clock.Advance(TimeSpan.FromSeconds(65));

        var key = await EnrollMfaForHardeningAsync(app, clock, email);

        using var scope = app.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        var origin = new RequestOrigin("portal", "sep-lock");

        // 1. Attacker submits wrong passwords across two rounds, escalating password lockout level to 2 (10 min).
        for (var i = 0; i < 5; i++)
        {
            Assert.True((await accounts.SignInAsync(email, "wrong password one", origin, default)).IsError);
        }

        // Valid password is now locked out.
        Assert.True((await accounts.SignInAsync(email, Password, origin, default)).IsError);

        // Advance past level-1 password lockout (5 min) and trigger level-2 (10 min).
        clock.Advance(TimeSpan.FromMinutes(6));
        for (var i = 0; i < 5; i++)
        {
            Assert.True((await accounts.SignInAsync(email, "wrong password two", origin, default)).IsError);
        }

        Assert.True((await accounts.SignInAsync(email, Password, origin, default)).IsError);

        // 2. Owner resets password while at password lockout level 2 -> password lockout clears unconditionally!
        var cid = (await accounts.RequestAsync(new ProofRequest(ProofPurpose.Reset, email, origin), default)).Value;
        var link = await PortalMfaAndSecurityIntegrationTests.ReadChallengeLinkSecretAsync(
            db.HostRuntimeConnectionString, secrets, cid);
        Assert.False((await accounts.ResetAsync(new Proof(cid, ProofPurpose.Reset, link), ResetPassword, origin, default)).IsError);

        // 3. Immediately (0s wait!), owner signs in with new password AND valid authenticator code!
        var pwOk = await accounts.SignInAsync(email, ResetPassword, origin, default);
        Assert.False(pwOk.IsError);
        Assert.True(pwOk.Value.RequiresSecondFactor);
        var mfaOk = await mfa.VerifyTotpChallengeAsync(
            actorId,
            "password",
            PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, clock.GetUtcNow()),
            origin,
            default);
        Assert.False(mfaOk.IsError);

        // 4. Conversely, 5 wrong MFA codes trigger MFA lockout level 1 (5 min), do NOT block password sign-in,
        //    and after expiry a single wrong MFA code returns InvalidMfaCode (not stale lockout) before level 2 (10 min).
        await VerifyMfaLockoutProgressionIndependentOfPasswordAsync(accounts, mfa, clock, email, actorId, origin);
    }

    private static async Task VerifyMfaLockoutProgressionIndependentOfPasswordAsync(
        IAccountOperations accounts,
        IMfaOperations mfa,
        HardeningClock clock,
        string email,
        Guid actorId,
        RequestOrigin origin)
    {
        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(
                Errors.Portal.InvalidMfaCode.Code,
                (await mfa.VerifyTotpChallengeAsync(actorId, "password", "000000", origin, default)).FirstError.Code);
        }

        var level1 = await mfa.VerifyTotpChallengeAsync(actorId, "password", "000000", origin, default);
        Assert.Equal("Portal.MfaLockedOutUntil", level1.FirstError.Code);

        // Password sign-in still succeeds (reaches MFA challenge) while MFA is locked out, and does NOT clear MFA lockout.
        var pwDuringMfaLock = await accounts.SignInAsync(email, ResetPassword, origin, default);
        Assert.False(pwDuringMfaLock.IsError);
        Assert.True(pwDuringMfaLock.Value.RequiresSecondFactor);

        // After level-1 MFA lockout expires, 1st wrong code returns InvalidMfaCode (not stale lockout) and 5th triggers 10-min level 2.
        clock.Advance(TimeSpan.FromMinutes(6));
        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(
                Errors.Portal.InvalidMfaCode.Code,
                (await mfa.VerifyTotpChallengeAsync(actorId, "password", "000000", origin, default)).FirstError.Code);
        }

        var level2 = await mfa.VerifyTotpChallengeAsync(actorId, "password", "000000", origin, default);
        Assert.Equal("Portal.MfaLockedOutUntil", level2.FirstError.Code);
        var expectedLevel2Deadline = clock.GetUtcNow().AddMinutes(10).ToOffset(TimeSpan.FromHours(5.5));
        Assert.Contains($"{expectedLevel2Deadline:yyyy-MM-dd HH:mm} IST", level2.FirstError.Description, StringComparison.Ordinal);
    }
}
