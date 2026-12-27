using System.Net;
using System.Text.RegularExpressions;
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
public sealed partial class PortalMfaAndSecurityIntegrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Password = "synthetic portal mfa phrase";
    private const string NewPassword = "updated synthetic portal phrase";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class PortalClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(int seconds) => _now = _now.AddSeconds(seconds);
    }

    private static (IdentityHostFactory Root, WebApplicationFactory<Host.Program> App, PortalClock Clock) CreateSut(
        ProvisionedDatabase db,
        string secretsPath,
        int accountPerMinute = 20)
    {
        var clock = new PortalClock();
        var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            new QueryCountInterceptor());
        var app = root.WithWebHostBuilder(b =>
        {
            b.UseSetting("Accounts:SmsEnabled", "true");
            b.UseSetting("Accounts:AccountPerMinute", accountPerMinute.ToString(System.Globalization.CultureInfo.InvariantCulture));
            b.UseSetting("Delivery:AllowedSmsPrefixes:1", "+120255501");
            b.ConfigureServices(s => s.AddSingleton<TimeProvider>(clock));
        });
        return (root, app, clock);
    }

    [Fact]
    public async Task AuthenticatorEnrollmentChallengeRecoveryAndPasswordReset_PreserveMfaAndEnforceLimits()
    {
        var secretsPath = Path.Combine(_tempDir, $"mfa-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath, accountPerMinute: 12);
        await using var _root = root;
        using var _app = app;

        const string email = "mfa.user@sankrav.test";
        var actorId = await EnrollUserAsync(app, db.HostRuntimeConnectionString, email, "MFA User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await SignInViaPortalAsync(browser, email, Password);

        var (formattedKey, recoveryCodes) = await EnrollAuthenticatorViaPortalAsync(browser, clock);
        await VerifyParallelEnrollmentRefusedAsync(app, clock, actorId, formattedKey);
        await VerifySignInSecondFactorAndReplayAsync(app, clock, email, formattedKey, recoveryCodes[0], recoveryCodes[1]);
        await VerifyPasswordResetDoesNotRemoveMfaAsync(app, db.HostRuntimeConnectionString, clock, email);
        await VerifySecondFactorRateLimitAsync(app, actorId);
    }

    [Fact]
    public async Task LastMethodGuardAndFreshProof_EnforceAtomicConcurrencyAndStepUpReturn()
    {
        var secretsPath = Path.Combine(_tempDir, $"guard-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var (root, app, clock) = CreateSut(db, secretsPath);
        await using var _root = root;
        using var _app = app;

        const string email = "guard.user@sankrav.test";
        const string phone = "+12025550142";
        var actorId = await EnrollUserAsync(app, db.HostRuntimeConnectionString, email, "Guard User");
        var (phoneContactId, revAfterPhone) = await AddVerifiedPhoneAsync(app, db.HostRuntimeConnectionString, actorId, email, phone);
        await VerifyConcurrentLastMethodRemovalAsync(app, actorId, revAfterPhone, phoneContactId);
        await VerifyFiveMinuteStepUpFlowAsync(app, db.HostRuntimeConnectionString, clock);
    }

    private static async Task<(string FormattedKey, string[] RecoveryCodes)> EnrollAuthenticatorViaPortalAsync(
        HttpClient browser,
        PortalClock clock)
    {
        var secResp = await browser.GetAsync("/Account/Security");
        Assert.Equal(HttpStatusCode.OK, secResp.StatusCode);
        var secHtml = await secResp.Content.ReadAsStringAsync();
        Assert.Contains("data-passkeys-enabled=\"false\"", secHtml, StringComparison.Ordinal);

        using var beginForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
        });
        using var monitor = new CommandMonitor();
        var beginResp = await browser.PostAsync("/Account/Security?handler=BeginMfa", beginForm);
        Assert.Equal(HttpStatusCode.OK, beginResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalMfaBeginPost", monitor.Take(), QueryBudgets.PortalMfaBeginPost);
        var beginHtml = await beginResp.Content.ReadAsStringAsync();
        Assert.Contains("<svg ", beginHtml, StringComparison.Ordinal);
        var enrollToken = ExtractInputValue(beginHtml, "enrollmentToken");
        Assert.Contains("copy-setup-key", beginHtml, StringComparison.Ordinal);
        Assert.Contains("otpauth://totp/", beginHtml, StringComparison.Ordinal);
        var formattedKey = ExtractSetupKey(beginHtml);

        var code1 = GenerateTotp(formattedKey, clock.GetUtcNow());
        using var confirmForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(beginHtml),
            ["enrollmentToken"] = enrollToken,
            ["code"] = code1,
        });
        _ = monitor.Take();
        var confirmResp = await browser.PostAsync("/Account/Security?handler=ConfirmMfa", confirmForm);
        Assert.Equal(HttpStatusCode.OK, confirmResp.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalMfaConfirmPost", monitor.Take(), QueryBudgets.PortalMfaConfirmPost);
        var recoveryCodes = ExtractRecoveryCodes(await confirmResp.Content.ReadAsStringAsync());
        Assert.Equal(10, recoveryCodes.Length);
        return (formattedKey, recoveryCodes);
    }

    private static async Task VerifyParallelEnrollmentRefusedAsync(
        WebApplicationFactory<Host.Program> app,
        PortalClock clock,
        Guid actorId,
        string formattedKey)
    {
        using var scope = app.Services.CreateScope();
        var mfaOps = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        clock.Advance(30);
        var dupCode = GenerateTotp(formattedKey, clock.GetUtcNow());
        var race = await Task.WhenAll(
            mfaOps.ConfirmEnrollmentAsync(new ConfirmMfaEnrollmentRequest(actorId, 3, formattedKey, dupCode, "Dup1"), default),
            mfaOps.ConfirmEnrollmentAsync(new ConfirmMfaEnrollmentRequest(actorId, 3, formattedKey, dupCode, "Dup2"), default));
        Assert.All(race, r => Assert.True(r.IsError));
    }

    private static async Task<(Guid PhoneContactId, long RevAfterPhone)> AddVerifiedPhoneAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        Guid actorId,
        string email,
        string phone)
    {
        using var scope = app.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var secrets = scope.ServiceProvider.GetRequiredService<AccountSecrets>();
        var origin = new RequestOrigin("portal", "net");
        var signIn = (await accounts.SignInAsync(email, Password, origin, default)).Value;
        var req = (await accounts.RequestAsync(new ProofRequest(ProofPurpose.Change, phone, origin, Recent: signIn), default)).Value;
        var code = await ReadChallengeCodeAsync(hostCs, secrets, req);
        var verified = (await accounts.VerifyAsync(new Proof(req, ProofPurpose.Change, code, signIn), origin, default)).Value;
        var contactId = await ScalarGuidAsync(
            hostCs,
            "SELECT id FROM public.account_contact WHERE actor=@actor AND kind='phone' AND state='verified' LIMIT 1",
            actorId);
        return (contactId, verified.Revision);
    }

    private static async Task VerifyConcurrentLastMethodRemovalAsync(
        WebApplicationFactory<Host.Program> app,
        Guid actorId,
        long revAfterPhone,
        Guid phoneContactId)
    {
        using var s1 = app.Services.CreateScope();
        using var s2 = app.Services.CreateScope();
        var p1 = s1.ServiceProvider.GetRequiredService<IPortalOperations>();
        var p2 = s2.ServiceProvider.GetRequiredService<IPortalOperations>();
        var results = await Task.WhenAll(
            p1.RemoveSignInMethodAsync(new RemoveMethodCommand(actorId, revAfterPhone, "password", null), default),
            p2.RemoveSignInMethodAsync(new RemoveMethodCommand(actorId, revAfterPhone, "phone", phoneContactId), default));
        Assert.Single(results, r => !r.IsError);
        var failed = Assert.Single(results, r => r.IsError);
        Assert.Equal(Errors.Portal.LastSignInMethod.Code, failed.FirstError.Code);

        var remainingRev = results.Single(r => !r.IsError).Value;
        var secondKind = results[0].IsError ? "password" : "phone";
        var secondRefusal = await p1.RemoveSignInMethodAsync(
            new RemoveMethodCommand(actorId, remainingRev, secondKind, secondKind == "phone" ? phoneContactId : null),
            default);
        Assert.True(secondRefusal.IsError);
        Assert.Equal(Errors.Portal.LastSignInMethod.Code, secondRefusal.FirstError.Code);
    }

    private static async Task VerifyFiveMinuteStepUpFlowAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        PortalClock clock)
    {
        const string freshEmail = "stepup.user@sankrav.test";
        await EnrollUserAsync(app, hostCs, freshEmail, "StepUp User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        await SignInViaPortalAsync(browser, freshEmail, Password);
        var secHtml = await (await browser.GetAsync("/Account/Security")).Content.ReadAsStringAsync();

        clock.Advance(360);
        using var pwForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(secHtml),
            ["newPassword"] = NewPassword,
        });
        var staleResp = await browser.PostAsync("/Account/Security?handler=Password", pwForm);
        Assert.Equal(HttpStatusCode.Redirect, staleResp.StatusCode);
        var stepUpLoc = staleResp.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/Account/VerifyAdditional?mode=stepup", stepUpLoc, StringComparison.Ordinal);

        var stepUpHtml = await (await browser.GetAsync(stepUpLoc)).Content.ReadAsStringAsync();
        using var stepForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(stepUpHtml),
            ["mode"] = "stepup",
            ["target"] = ExtractInputValue(stepUpHtml, "target"),
            ["identifier"] = freshEmail,
            ["password"] = Password,
        });
        var stepPost = await browser.PostAsync("/Account/VerifyAdditional?handler=StepUpPassword", stepForm);
        Assert.Equal(HttpStatusCode.Redirect, stepPost.StatusCode);
        var stepRedirect = stepPost.Headers.Location?.OriginalString ?? string.Empty;
        Assert.Contains("/Account/Security?focus=security-new-password", stepRedirect, StringComparison.Ordinal);
    }

    private static async Task VerifySignInSecondFactorAndReplayAsync(
        WebApplicationFactory<Host.Program> app,
        PortalClock clock,
        string email,
        string formattedKey,
        string recoveryCode1,
        string recoveryCode2)
    {
        using var freshBrowser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var mfaHtml = await SubmitFirstFactorAndVerifyNoCookieAsync(freshBrowser, email);

        clock.Advance(30);
        var totpCode = GenerateTotp(formattedKey, clock.GetUtcNow());
        using var totpForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(mfaHtml),
            ["code"] = totpCode,
        });
        using var monitor = new CommandMonitor();
        var totpPost = await freshBrowser.PostAsync("/Account/VerifyAdditional?handler=Totp", totpForm);
        Assert.Equal(HttpStatusCode.Redirect, totpPost.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalMfaChallengePost", monitor.Take(), QueryBudgets.PortalMfaChallengePost);

        using var replayBrowser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var rMfaHtml = await SubmitFirstFactorAndVerifyNoCookieAsync(replayBrowser, email);
        using var rTotp = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(rMfaHtml),
            ["code"] = totpCode,
        });
        Assert.Equal(HttpStatusCode.OK, (await replayBrowser.PostAsync("/Account/VerifyAdditional?handler=Totp", rTotp)).StatusCode);

        using var recForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(rMfaHtml),
            ["recoveryCode"] = recoveryCode1,
        });
        _ = monitor.Take();
        var recPost = await replayBrowser.PostAsync("/Account/VerifyAdditional?handler=Recovery", recForm);
        Assert.Equal(HttpStatusCode.Redirect, recPost.StatusCode);
        QueryBudgets.AssertWithinBudget("PortalRecoveryCodePost", monitor.Take(), QueryBudgets.PortalRecoveryCodePost);

        using var scope = app.Services.CreateScope();
        var mfaOps = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        var net2 = new RequestOrigin("portal", "net2");
        var actorId = (await scope.ServiceProvider.GetRequiredService<IAccountOperations>()
            .SignInAsync(email, Password, net2, default)).Value.Actor;
        Assert.True((await mfaOps.VerifyRecoveryCodeAsync(actorId, "password", recoveryCode1, net2, default)).IsError);
        var regen = await mfaOps.RegenerateRecoveryCodesAsync(actorId, 3, default);
        Assert.False(regen.IsError);
        Assert.Equal(10, regen.Value.RecoveryCodes.Count);
        Assert.True((await mfaOps.VerifyRecoveryCodeAsync(actorId, "password", recoveryCode2, net2, default)).IsError);
    }

    private static async Task<string> SubmitFirstFactorAndVerifyNoCookieAsync(HttpClient browser, string email)
    {
        var signInHtml = await (await browser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        using var firstForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(signInHtml),
            ["identifier"] = email,
            ["password"] = Password,
        });
        var firstPost = await browser.PostAsync("/Account/SignIn", firstForm);
        Assert.Equal(HttpStatusCode.Redirect, firstPost.StatusCode);
        Assert.StartsWith("/Account/VerifyAdditional", firstPost.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);
        var setCookies = firstPost.Headers.TryGetValues("Set-Cookie", out var sc) ? sc.ToArray() : [];
        Assert.DoesNotContain(setCookies, c => c.Contains("__Host-sankrav-id=", StringComparison.Ordinal));
        var mfaPage = await browser.GetAsync(firstPost.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, mfaPage.StatusCode);
        return await mfaPage.Content.ReadAsStringAsync();
    }

    private static async Task VerifyPasswordResetDoesNotRemoveMfaAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        PortalClock clock,
        string email)
    {
        clock.Advance(70);
        using var scope = app.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var secrets = scope.ServiceProvider.GetRequiredService<AccountSecrets>();
        var origin = new RequestOrigin("portal", "reset-net");
        var req = (await accounts.RequestAsync(new ProofRequest(ProofPurpose.Reset, email, origin), default)).Value;
        var linkSecret = await ReadChallengeLinkSecretAsync(hostCs, secrets, req);
        var reset = await accounts.ResetAsync(new Proof(req, ProofPurpose.Reset, linkSecret), NewPassword, origin, default);
        Assert.False(reset.IsError);

        var signIn = await accounts.SignInAsync(email, NewPassword, origin, default);
        Assert.False(signIn.IsError);
        Assert.True(signIn.Value.RequiresSecondFactor);
    }

    private static async Task VerifySecondFactorRateLimitAsync(WebApplicationFactory<Host.Program> app, Guid actorId)
    {
        using var scope = app.Services.CreateScope();
        var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        var origin = new RequestOrigin("portal", "abuse-net");
        var hitUnavailable = false;
        for (var i = 0; i < 15; i++)
        {
            var res = await mfa.VerifyTotpChallengeAsync(actorId, "password", "000000", origin, default);
            Assert.True(res.IsError);
            if (res.FirstError == Errors.Account.Unavailable)
            {
                hitUnavailable = true;
                break;
            }
        }

        Assert.True(hitUnavailable, "Repeated invalid TOTP guesses must hit distributed rate limit.");
    }

    internal static async Task<Guid> EnrollUserAsync(
        WebApplicationFactory<Host.Program> app,
        string hostCs,
        string email,
        string name)
    {
        using var scope = app.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var secrets = scope.ServiceProvider.GetRequiredService<AccountSecrets>();
        var origin = new RequestOrigin("portal", "enroll-net");
        var id = (await accounts.RequestAsync(
            new ProofRequest(ProofPurpose.Enrollment, email, origin, new Registration(name, "en-IN", true), Password),
            default)).Value;
        var code = await ReadChallengeCodeAsync(hostCs, secrets, id);
        var verified = await accounts.VerifyAsync(new Proof(id, ProofPurpose.Enrollment, code), origin, default);
        Assert.False(verified.IsError);
        return verified.Value.Actor;
    }

    internal static async Task SignInViaPortalAsync(HttpClient browser, string email, string password, bool remember = false)
    {
        var html = await (await browser.GetAsync("/Account/SignIn")).Content.ReadAsStringAsync();
        var fields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["identifier"] = email,
            ["password"] = password,
        };
        if (remember)
        {
            fields["remember"] = "true";
        }

        using var form = new FormUrlEncodedContent(fields);
        var resp = await browser.PostAsync("/Account/SignIn", form);
        Assert.Equal(HttpStatusCode.Redirect, resp.StatusCode);
    }

    internal static async Task<string> ReadChallengeCodeAsync(string hostCs, AccountSecrets secrets, Guid challengeId)
    {
        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT payload FROM public.account_delivery WHERE challenge=@id", conn);
        cmd.Parameters.AddWithValue("id", challengeId);
        var payload = Assert.IsType<byte[]>(await cmd.ExecuteScalarAsync());
        return secrets.Open(payload).Body.Split('\n')[0][^6..];
    }

    internal static async Task<string> ReadChallengeLinkSecretAsync(string hostCs, AccountSecrets secrets, Guid challengeId)
    {
        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT payload FROM public.account_delivery WHERE challenge=@id", conn);
        cmd.Parameters.AddWithValue("id", challengeId);
        var payload = Assert.IsType<byte[]>(await cmd.ExecuteScalarAsync());
        return secrets.Open(payload).Body.Split('.')[^1];
    }

    private static async Task<Guid> ScalarGuidAsync(string hostCs, string sql, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("actor", actorId);
        return Assert.IsType<Guid>(await cmd.ExecuteScalarAsync());
    }

    internal static string GenerateTotp(string base32Key, DateTimeOffset nowUtc)
    {
        Assert.True(TotpAlgorithm.TryBase32Decode(base32Key, out var bytes));
        return TotpAlgorithm.ComputeCode(bytes, nowUtc.ToUnixTimeSeconds() / 30);
    }

    internal static string ExtractInputValue(string html, string name)
    {
        var match = Regex.Match(html, $"name=\"{Regex.Escape(name)}\"[^>]*value=\"([^\"]*)\"", RegexOptions.CultureInvariant);
        Assert.True(match.Success, $"Missing hidden input '{name}'.");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }

    internal static string ExtractSetupKey(string html)
    {
        var match = SetupKeyRegex().Match(html);
        Assert.True(match.Success, "Missing data-mfa-key setup key.");
        return match.Groups["val"].Value;
    }

    internal static string[] ExtractRecoveryCodes(string html) =>
        [.. RecoveryCodeRegex().Matches(html).Select(m => m.Groups["val"].Value)];

    [GeneratedRegex("data-mfa-key=\"true\"[^>]*>(?<val>[^<]+)<", RegexOptions.CultureInvariant)]
    private static partial Regex SetupKeyRegex();

    [GeneratedRegex("<li>(?<val>[A-Z2-9]{5}-[A-Z2-9]{5})</li>", RegexOptions.CultureInvariant)]
    private static partial Regex RecoveryCodeRegex();
}
