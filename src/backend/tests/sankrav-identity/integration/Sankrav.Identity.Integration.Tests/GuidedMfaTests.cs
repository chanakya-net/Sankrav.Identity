using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Accounts;
using static Sankrav.Identity.Integration.Tests.PortalMfaAndSecurityIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class GuidedMfaTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Issuer = "https://accounts.sankrav.test";
    private const string Callback = "https://garage.sankrav.test/api/identity/callback";
    private const string Client = "garage-web-local";
    private const string Email = "guided@sankrav.test";
    private const string Password = "synthetic oidc phrase";
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task NewRegistrationRequiresItsOriginalBrowserAndResumesDirectlyWithMfa(bool shared)
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var pkce = StubOidcClient.CreatePkce();
        var authorize = AuthorizationUrl(pkce, shared);
        var (_, location) = await new StubOidcClient(browser).StartInteractiveAuthorizeAsync(authorize);
        var resume = ReturnUrl(location);
        var registration = await CreateAsync(browser, resume);
        Assert.Equal(!shared, registration.Form.Contains("data-masked-destination", StringComparison.Ordinal));
        Assert.DoesNotContain(Email, registration.Form, StringComparison.OrdinalIgnoreCase);
        var accounts = host.Services.GetRequiredService<AccountSecrets>();
        var code = await ReadChallengeCodeAsync(db.HostRuntimeConnectionString, accounts, registration.Id);
        var fields = VerifyFields(registration.Id, code, resume);

        using var foreign = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var other = await foreign.GetStringAsync("/Account/Verify");
        using var denied = await SubmitAsync(foreign, "/Account/Verify", other, fields);
        Assert.Equal(HttpStatusCode.OK, denied.StatusCode);
        fields.Remove("returnUrl");
        using var stripped = await SubmitAsync(foreign, "/Account/Verify", other, fields);
        Assert.Equal(HttpStatusCode.OK, stripped.StatusCode);
        fields["returnUrl"] = resume + "&state=other";
        using var modified = await SubmitAsync(browser, "/Account/Verify", registration.Form, fields);
        Assert.Equal(HttpStatusCode.OK, modified.StatusCode);
        fields["returnUrl"] = resume;
        using var confirmed = await SubmitAsync(browser, "/Account/Verify", registration.Form, fields);
        Assert.Equal(HttpStatusCode.Redirect, confirmed.StatusCode);
        Assert.Equal(resume, confirmed.Headers.Location!.OriginalString);
        using var setup = await browser.GetAsync(resume);
        var destination = setup.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/Security?", destination, StringComparison.Ordinal);
        var form = await browser.GetStringAsync(destination);
        Assert.Equal(!shared, form.Contains("otpauth://totp/", StringComparison.Ordinal));
        Assert.Equal(!shared, form.Contains("id=\"copy-setup-key\"", StringComparison.Ordinal));
        Assert.DoesNotContain("id=\"security-new-password\"", form, StringComparison.Ordinal);
        Assert.Contains("data-cancel-link", form, StringComparison.Ordinal);
        var next = ReturnUrl(destination);
        using var enrolled = await ConfirmAsync(browser, form, next);
        var html = await enrolled.Content.ReadAsStringAsync();
        Assert.Equal(10, ExtractRecoveryCodes(html).Length);
        Assert.Contains("Continue to Sankrav Garage", html, StringComparison.Ordinal);
        Assert.Equal(!shared, html.Contains("copy-recovery-codes", StringComparison.Ordinal));
        Assert.Equal(!shared, html.Contains("download-recovery-codes", StringComparison.Ordinal));
        await RedeemAsync(host, browser, pkce, next);

        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = "SELECT mode FROM identity_provider_sessions WHERE revoked_at_utc IS NULL";
        Assert.Equal(shared ? "shared" : "browser", await query.ExecuteScalarAsync());
    }

    [Fact]
    public async Task FreshOwnerResumesDirectlyWhileAnOlderPrimarySessionMustReconfirmBeforeSetup()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        var actor = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "Asha");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await SignInViaPortalAsync(browser, Email, Password);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = "UPDATE identity_provider_sessions SET auth_time_utc=now()-interval '6 minutes' WHERE actor=$1";
        query.Parameters.AddWithValue(actor);
        Assert.Equal(1, await query.ExecuteNonQueryAsync());
        var pkce = StubOidcClient.CreatePkce();
        using var first = await browser.GetAsync(AuthorizationUrl(pkce, false));
        var setup = first.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/Security?", setup, StringComparison.Ordinal);
        using var stale = await browser.GetAsync(setup);
        var challenge = stale.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/VerifyAdditional?", challenge, StringComparison.Ordinal);
        var html = await browser.GetStringAsync(challenge);
        var resume = ReturnUrl(challenge);
        using var primary = await SubmitAsync(browser, "/Account/VerifyAdditional?handler=StepUpPassword", html, new()
        {
            ["mode"] = "stepup",
            ["target"] = ExtractInputValue(html, "target"),
            ["identifier"] = Email,
            ["password"] = Password,
            ["returnUrl"] = resume,
        });
        Assert.Equal(resume, ReturnUrl(primary.Headers.Location!.OriginalString));
        var form = await browser.GetStringAsync(primary.Headers.Location);
        using var completed = await ConfirmAsync(browser, form, resume);
        Assert.Equal(10, ExtractRecoveryCodes(await completed.Content.ReadAsStringAsync()).Length);
        await RedeemAsync(host, browser, pkce, resume);
        var next = StubOidcClient.CreatePkce();
        await RedeemAsync(host, browser, next, AuthorizationUrl(next, false));
    }

    [Fact]
    public async Task GuidedEnrollmentIsBoundToTheOriginalRequestAndCannotBeReplayed()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "Asha");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await SignInViaPortalAsync(browser, Email, Password);
        using var prompt = await browser.GetAsync(AuthorizationUrl(StubOidcClient.CreatePkce(), false));
        var setup = prompt.Headers.Location!.OriginalString;
        var form = await browser.GetStringAsync(setup);
        var resume = ReturnUrl(setup);
        using var signedOut = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        using var redirected = await signedOut.GetAsync(setup);
        Assert.Equal(resume, redirected.Headers.Location?.OriginalString);
        using var swapped = await ConfirmAsync(browser, form, resume + "&state=other");
        var restart = await swapped.Content.ReadAsStringAsync();
        Assert.Empty(ExtractRecoveryCodes(restart));
        Assert.Contains("restart-enrollment", restart, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"\"", restart, StringComparison.Ordinal);
        using var confirmed = await ConfirmAsync(browser, form, resume);
        Assert.Equal(10, ExtractRecoveryCodes(await confirmed.Content.ReadAsStringAsync()).Length);
        using var repeated = await ConfirmAsync(browser, form, resume);
        Assert.Empty(ExtractRecoveryCodes(await repeated.Content.ReadAsStringAsync()));
        using var revisit = await browser.GetAsync(setup);
        Assert.Equal(resume, revisit.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task BoundEnrollmentExpiresAtTheCodeDeadlineWithoutALinkOrSession()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        var clock = new EnrollmentClock();
        using var host = root.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(clock)));
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var resume = AuthorizationUrl(StubOidcClient.CreatePkce(), false);
        var registration = await CreateAsync(browser, resume);
        var data = host.Services.GetRequiredService<AccountSecrets>();
        var code = await ReadChallengeCodeAsync(db.HostRuntimeConnectionString, data, registration.Id);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = "SELECT link_digest IS NULL AND expires=code_until FROM account_challenge WHERE id=$1";
        query.Parameters.AddWithValue(registration.Id);
        Assert.True(Assert.IsType<bool>(await query.ExecuteScalarAsync()));

        clock.Now = clock.Now.AddMinutes(6);
        using var expired = await SubmitAsync(
            browser, "/Account/Verify", registration.Form, VerifyFields(registration.Id, code, resume));
        Assert.Equal(HttpStatusCode.OK, expired.StatusCode);
        var retry = await expired.Content.ReadAsStringAsync();
        Assert.Contains("error-summary", retry, StringComparison.Ordinal);
        Assert.Contains("restart-registration", retry, StringComparison.Ordinal);
        query.Parameters.Clear();
        query.CommandText = "SELECT NOT EXISTS(SELECT FROM identity_provider_sessions)";
        Assert.True(Assert.IsType<bool>(await query.ExecuteScalarAsync()));
        var fresh = await CreateAsync(browser, resume);
        var nextCode = await ReadChallengeCodeAsync(db.HostRuntimeConnectionString, data, fresh.Id);
        using var verified = await SubmitAsync(browser, "/Account/Verify", fresh.Form, VerifyFields(fresh.Id, nextCode, resume));
        Assert.Equal(resume, verified.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task ExistingAccountIsNeverSignedInByARegistrationAttempt()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        var clock = new EnrollmentClock();
        using var host = root.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(clock)));
        var actor = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "Asha");
        clock.Now = clock.Now.AddSeconds(61);
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var resume = AuthorizationUrl(StubOidcClient.CreatePkce(), false);
        var registration = await CreateAsync(browser, resume);
        using var denied = await SubmitAsync(
            browser, "/Account/Verify", registration.Form, VerifyFields(registration.Id, "123456", resume));
        Assert.Equal(HttpStatusCode.OK, denied.StatusCode);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT NOT EXISTS(SELECT FROM account_challenge WHERE id=$1)
              AND NOT EXISTS(SELECT FROM identity_provider_sessions WHERE actor=$2)
            """;
        query.Parameters.AddWithValue(registration.Id);
        query.Parameters.AddWithValue(actor);
        Assert.True(Assert.IsType<bool>(await query.ExecuteScalarAsync()));
    }

    [Fact]
    public async Task EnrolledAccountWithPrimaryProofOnlyUsesStepUpAndCanCancelBackToTheProduct()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        var actor = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "Asha");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await SignInViaPortalAsync(browser, Email, Password);
        var codes = await PackagedClientInteroperabilityTests.EnrollAuthenticatorAsync(browser);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = "UPDATE identity_provider_sessions SET amr=ARRAY['password'] WHERE actor=$1";
        query.Parameters.AddWithValue(actor);
        Assert.Equal(1, await query.ExecuteNonQueryAsync());

        var pkce = StubOidcClient.CreatePkce();
        var authorize = AuthorizationUrl(pkce, false);
        using var prompt = await browser.GetAsync(authorize);
        var step = prompt.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/VerifyAdditional?", step, StringComparison.Ordinal);
        var html = await browser.GetStringAsync(step);
        Assert.Contains("mfa-totp-code", html, StringComparison.Ordinal);
        Assert.DoesNotContain("stepup-password", html, StringComparison.Ordinal);
        var fields = new Dictionary<string, string> { ["mode"] = "stepup", ["returnUrl"] = ReturnUrl(step) };
        using var cancelled = await SubmitAsync(browser, "/Account/VerifyAdditional?handler=Cancel", html, fields);
        Assert.StartsWith(Callback + "?error=access_denied&state=guided&iss=",
            cancelled.Headers.Location!.AbsoluteUri, StringComparison.Ordinal);

        using var retry = await browser.GetAsync(authorize);
        var location = retry.Headers.Location!.OriginalString;
        var challenge = await browser.GetStringAsync(location);
        fields["returnUrl"] = ReturnUrl(location);
        fields["recoveryCode"] = codes[0];
        using var second = await SubmitAsync(browser, "/Account/VerifyAdditional?handler=Recovery", challenge, fields);
        Assert.Equal(fields["returnUrl"], second.Headers.Location?.OriginalString);
        await RedeemAsync(host, browser, pkce, fields["returnUrl"], "recovery");
    }

    [Fact]
    public async Task ASecondTabCannotClobberTheFirstRegistrationCookie()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var resume = AuthorizationUrl(StubOidcClient.CreatePkce(), false);
        var first = await CreateAsync(browser, resume);
        var other = await CreateAsync(browser, AuthorizationUrl(StubOidcClient.CreatePkce(), false), "other@sankrav.test");
        Assert.NotEqual(other.Id, first.Id);
        var data = host.Services.GetRequiredService<AccountSecrets>();
        var code = await ReadChallengeCodeAsync(db.HostRuntimeConnectionString, data, first.Id);
        using var result = await SubmitAsync(browser, "/Account/Verify", first.Form, VerifyFields(first.Id, code, resume));
        Assert.Equal(resume, result.Headers.Location?.OriginalString);
    }

    [Theory]
    [InlineData("/Account/SignIn?shared=true")]
    [InlineData("/Account/SignIn?handler=Switch")]
    [InlineData("/Account/ContinueAs?handler=Switch")]
    public async Task SharedEntryAndAccountSwitchClearAllPendingRegistrationCookies(string destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var resume = AuthorizationUrl(StubOidcClient.CreatePkce(), false);
        var first = await CreateAsync(browser, resume);
        var second = await CreateAsync(browser, resume, "different@sankrav.test");
        using var change = destination.Contains("handler=", StringComparison.Ordinal)
            ? await SubmitAsync(browser, destination, second.Form, new() { ["returnUrl"] = resume })
            : await browser.GetAsync(destination);
        var deleted = change.Headers.GetValues("Set-Cookie")
            .Where(c => c.StartsWith("__Host-sankrav-registration-", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, deleted.Count);
        var accounts = host.Services.GetRequiredService<AccountSecrets>();
        var code = await ReadChallengeCodeAsync(db.HostRuntimeConnectionString, accounts, first.Id);
        using var result = await SubmitAsync(browser, "/Account/Verify", first.Form, VerifyFields(first.Id, code, resume));
        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Contains("restart-registration", await result.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/connect/logout?client_id=garage-web-local")]
    [InlineData("/Account/Devices?handler=SignOutHere")]
    [InlineData("/Account/Devices?handler=SignOutEverywhere")]
    public async Task ProviderSignOutRemovesPendingRegistrationCookies(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "Asha");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await SignInViaPortalAsync(browser, Email, Password);
        var resume = AuthorizationUrl(StubOidcClient.CreatePkce(), false);
        var registration = await CreateAsync(browser, resume, "pending@sankrav.test");
        var fields = new Dictionary<string, string> { ["confirmed"] = "true" };
        using var result = path.StartsWith("/connect", StringComparison.Ordinal)
            ? await LogoutConfirmation.SubmitAsync(browser, path)
            : await SubmitAsync(browser, path, registration.Form, fields);
        Assert.True((int)result.StatusCode is >= 200 and < 400);
        var cookie = $"__Host-sankrav-registration-{registration.Id:N}=;";
        Assert.Contains(result.Headers.GetValues("Set-Cookie"), c => c.StartsWith(cookie, StringComparison.Ordinal));
    }

    [Fact]
    public async Task UnlistedConfidentialClientRetainsLinkVerificationAndRequiresSeparateSignIn()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var resume = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", "https://stub.sankrav.test/signin-callback", "openid", "state", "nonce", StubOidcClient.CreatePkce().Challenge));
        var registration = await CreateAsync(browser, resume);
        var data = host.Services.GetRequiredService<AccountSecrets>();
        var link = await ReadChallengeLinkSecretAsync(db.HostRuntimeConnectionString, data, registration.Id);
        Assert.NotEmpty(link);
        using var verified = await SubmitAsync(
            browser, "/Account/Verify", registration.Form, VerifyFields(registration.Id, link, resume));
        Assert.Equal(HttpStatusCode.OK, verified.StatusCode);
        Assert.Contains("Sign in to continue", await verified.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        using var product = await browser.GetAsync(resume);
        Assert.StartsWith("/Account/SignIn", product.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    private sealed class EnrollmentClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static string AuthorizationUrl(PkceChallenge pkce, bool shared) =>
        StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            Client, Callback, "openid profile email", "guided", "nonce", pkce.Challenge,
            ExtraQuery: "required_verified_email=true&acr_values=mfa&require_mfa=true"
                + (shared ? "&shared_device=true&max_age=0&prompt=login" : "")));

    internal static string ReturnUrl(string location) =>
        QueryHelpers.ParseQuery(new Uri(new Uri(Issuer), location).Query)["returnUrl"].ToString();

    internal static async Task<(Guid Id, string Form)> CreateAsync(HttpClient browser, string resume, string email = Email)
    {
        var html = await browser.GetStringAsync("/Account/Create?returnUrl=" + Uri.EscapeDataString(resume));
        using var create = await SubmitAsync(browser, "/Account/Create", html, new()
        {
            ["name"] = "Asha",
            ["language"] = "en-IN",
            ["destination"] = email,
            ["password"] = Password,
            ["accepted"] = "true",
            ["phone"] = "false",
            ["returnUrl"] = resume,
        });
        Assert.Equal(HttpStatusCode.Redirect, create.StatusCode);
        var form = await browser.GetStringAsync(create.Headers.Location);
        return (Guid.Parse(ExtractInputValue(form, "id")), form);
    }

    internal static Dictionary<string, string> VerifyFields(Guid id, string code, string resume) => new()
    {
        ["id"] = id.ToString(),
        ["value"] = code,
        ["purpose"] = "Enrollment",
        ["mode"] = "remembered",
        ["returnUrl"] = resume,
    };

    private static Task<HttpResponseMessage> ConfirmAsync(HttpClient browser, string html, string resume) =>
        SubmitAsync(browser, "/Account/Security?handler=ConfirmMfa", html, new()
        {
            ["enrollmentToken"] = ExtractInputValue(html, "enrollmentToken"),
            ["code"] = GenerateTotp(ExtractSetupKey(html), DateTimeOffset.UtcNow),
            ["returnUrl"] = resume,
        });

    internal static async Task<HttpResponseMessage> SubmitAsync(
        HttpClient browser, string target, string html, Dictionary<string, string> fields)
    {
        fields["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html);
        using var body = new FormUrlEncodedContent(fields);
        return await browser.PostAsync(target, body);
    }

    private async Task RedeemAsync(
        IdentityHostFactory host, HttpClient browser, PkceChallenge pkce, string resume, string method = "totp")
    {
        using var response = await browser.GetAsync(resume);
        var callback = Assert.IsType<Uri>(response.Headers.Location);
        Assert.StartsWith(Callback, callback.AbsoluteUri, StringComparison.Ordinal);
        var code = QueryHelpers.ParseQuery(callback.Query)["code"].ToString();
        Assert.NotEmpty(code);
        var secret = (await host.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, Client, default)).Value;
        var token = await new StubOidcClient(browser).RedeemCodeAsync(new RedeemParams(Client, Callback, code, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var keys = await browser.GetStringAsync("/.well-known/jwks");
        var result = await new ReferenceIdTokenValidator(Issuer, fixture.RepoRoot).ValidateAsync(token.IdToken!, keys, Client, "nonce");
        Assert.NotNull(result);
        Assert.Contains("mfa", result.Amr);
        Assert.Contains(method, result.Amr);
        Assert.True(result.EmailVerified);
        Assert.Equal(Email, result.Email);
    }

    public void Dispose() => Directory.Delete(_temp, true);
}
