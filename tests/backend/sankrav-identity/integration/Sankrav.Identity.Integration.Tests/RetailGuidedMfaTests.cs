using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Accounts;
using static Sankrav.Identity.Integration.Tests.GuidedMfaTests;
using static Sankrav.Identity.Integration.Tests.PortalMfaAndSecurityIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RetailGuidedMfaTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Client = "retail-web-local";
    private const string Callback = "https://retail.sankrav.test:9443/api/identity/callback";
    private const string Email = "retail-guided@sankrav.test";
    private const string Password = "synthetic oidc phrase";
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;
    private readonly EnrollmentClock _clock = new();

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 0)]
    [InlineData(true, 9)]
    public async Task VerifiedRegistrationStartsSetupThenRequiresNewPrimaryAndTotpForOriginalRequest(
        bool shared,
        int subMicrosecondTicks)
    {
        _clock.Now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddTicks(subMicrosecondTicks);
        var (db, host) = await CreateSutAsync();
        await using var root = host;
        using var app = host.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(_clock)));
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var pkce = StubOidcClient.CreatePkce();
        var authorize = AuthorizationUrl(pkce, shared);
        var (_, location) = await new StubOidcClient(browser).StartInteractiveAuthorizeAsync(authorize);
        var resume = ReturnUrl(location);
        // The challenge retains .NET ticks, but PostgreSQL truncates session times to microseconds.
        _clock.Now = _clock.Now.AddMicroseconds(1);
        var registration = await CreateAsync(browser, resume, Email);
        var data = app.Services.GetRequiredService<AccountSecrets>();
        var code = await ReadChallengeCodeAsync(db.HostRuntimeConnectionString, data, registration.Id);
        using var verified = await SubmitAsync(
            browser, "/Account/Verify", registration.Form, VerifyFields(registration.Id, code, resume));
        Assert.Equal(resume, verified.Headers.Location?.OriginalString);

        var (next, key) = await EnrollAsync(browser, resume, shared);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = "SELECT count(*) FROM identity_provider_sessions WHERE revoked_at_utc IS NULL";
        Assert.Equal(0L, await query.ExecuteScalarAsync());
        var challenge = await SubmitPrimaryAsync(browser, next);
        Assert.Equal(0L, await query.ExecuteScalarAsync());
        await CompleteTotpAsync(browser, next, key, challenge);

        await RedeemAsync(app, browser, pkce, next);
        query.CommandText = "SELECT mode FROM identity_provider_sessions WHERE revoked_at_utc IS NULL";
        Assert.Equal(shared ? "shared" : "browser", await query.ExecuteScalarAsync());
    }

    [Fact]
    public async Task FreshPrimarySessionCanEnrollWithoutSigningInBeforeSetup()
    {
        var (db, host) = await CreateSutAsync();
        await using var root = host;
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "Asha");
        await SignInViaPortalAsync(browser, Email, Password);
        var (next, _) = await EnrollAsync(browser, AuthorizationUrl(StubOidcClient.CreatePkce(), false), false);
        using var restart = await browser.GetAsync(next);
        Assert.StartsWith("/Account/SignIn?", restart.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StalePrimarySessionMustRenewProofBeforeRetailShowsSetup()
    {
        var (db, host) = await CreateSutAsync();
        await using var root = host;
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var actor = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "Asha");
        await SignInViaPortalAsync(browser, Email, Password);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = "UPDATE identity_provider_sessions SET auth_time_utc=now()-interval '6 minutes' WHERE actor=$1";
        query.Parameters.AddWithValue(actor);
        Assert.Equal(1, await query.ExecuteNonQueryAsync());

        var request = AuthorizationUrl(StubOidcClient.CreatePkce(), false);
        using var setup = await browser.GetAsync(request);
        Assert.StartsWith("/Account/Security?", setup.Headers.Location?.OriginalString, StringComparison.Ordinal);
        using var challenge = await browser.GetAsync(setup.Headers.Location);
        Assert.StartsWith("/Account/VerifyAdditional?", challenge.Headers.Location?.OriginalString, StringComparison.Ordinal);
        var form = await browser.GetStringAsync(challenge.Headers.Location);
        Assert.Contains("stepup-password", form, StringComparison.Ordinal);
        Assert.DoesNotContain("mfa-first-code", form, StringComparison.Ordinal);
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host)> CreateSutAsync()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        var host = new IdentityHostFactory(db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        return (db, host);
    }

    private static string AuthorizationUrl(PkceChallenge pkce, bool shared) =>
        StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            Client, Callback, "openid profile email", "retail-guided", "nonce", pkce.Challenge,
            ExtraQuery: "required_verified_email=true&acr_values=mfa&require_mfa=true"
                + (shared ? "&shared_device=true&max_age=0&prompt=login" : "")));

    private async Task<(string Resume, string Key)> EnrollAsync(HttpClient browser, string resume, bool shared)
    {
        using var setup = await browser.GetAsync(resume);
        var destination = setup.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/Security?", destination, StringComparison.Ordinal);
        var form = await browser.GetStringAsync(destination);
        var key = ExtractSetupKey(form);
        var next = ReturnUrl(destination);
        using var enrolled = await SubmitAsync(browser, "/Account/Security?handler=ConfirmMfa", form, new()
        {
            ["enrollmentToken"] = ExtractInputValue(form, "enrollmentToken"),
            ["code"] = GenerateTotp(key, _clock.Now),
            ["returnUrl"] = next,
        });
        var html = await enrolled.Content.ReadAsStringAsync();
        Assert.Equal(10, ExtractRecoveryCodes(html).Length);
        Assert.Contains("sign-in-after-setup", html, StringComparison.Ordinal);
        Assert.Contains("Continue to Sankrav Retail", html, StringComparison.Ordinal);
        Assert.Contains($"id=\"continue-product\" href=\"{next}\"", WebUtility.HtmlDecode(html), StringComparison.Ordinal);
        Assert.Equal(!shared, html.Contains("copy-recovery-codes", StringComparison.Ordinal));
        Assert.Equal(!shared, html.Contains("download-recovery-codes", StringComparison.Ordinal));
        return (next, key);
    }

    private async Task<string> SubmitPrimaryAsync(HttpClient browser, string next)
    {
        using var resume = await browser.GetAsync(next);
        var signIn = resume.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/SignIn?", signIn, StringComparison.Ordinal);
        Assert.Equal(next, ReturnUrl(signIn));
        var html = await browser.GetStringAsync(signIn);
        _clock.Now = _clock.Now.AddMicroseconds(1);
        using var first = await SubmitAsync(browser, "/Account/SignIn", html, new()
        {
            ["identifier"] = Email,
            ["password"] = Password,
            ["returnUrl"] = next,
        });
        var location = first.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/VerifyAdditional?", location, StringComparison.Ordinal);
        Assert.Equal(next, ReturnUrl(location));
        return await browser.GetStringAsync(location);
    }

    private async Task CompleteTotpAsync(HttpClient browser, string next, string key, string challenge)
    {
        const string path = "/Account/VerifyAdditional?handler=Totp";
        var fields = new Dictionary<string, string> { ["code"] = GenerateTotp(key, _clock.Now), ["returnUrl"] = next };
        using var replay = await SubmitAsync(browser, path, challenge, fields);
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
        var retry = await replay.Content.ReadAsStringAsync();
        Assert.Contains("mfa-totp-code", retry, StringComparison.Ordinal);
        _clock.Now = _clock.Now.AddSeconds(30);
        fields["code"] = GenerateTotp(key, _clock.Now);
        using var accepted = await SubmitAsync(browser, path, retry, fields);
        Assert.Equal(next, accepted.Headers.Location?.OriginalString);
    }

    private async Task RedeemAsync(WebApplicationFactory<Host.Program> host, HttpClient browser, PkceChallenge pkce, string next)
    {
        using var response = await browser.GetAsync(next);
        var callback = Assert.IsType<Uri>(response.Headers.Location);
        Assert.StartsWith(Callback, callback.AbsoluteUri, StringComparison.Ordinal);
        var query = QueryHelpers.ParseQuery(callback.Query);
        Assert.Equal("retail-guided", query["state"].ToString());
        var secret = (await host.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, Client, default)).Value;
        var token = await new StubOidcClient(browser).RedeemCodeAsync(
            new RedeemParams(Client, Callback, query["code"].ToString(), pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var keys = await browser.GetStringAsync("/.well-known/jwks");
        var result = await new ReferenceIdTokenValidator("https://accounts.sankrav.test", fixture.RepoRoot)
            .ValidateAsync(token.IdToken!, keys, Client, "nonce");
        Assert.NotNull(result);
        Assert.Contains("mfa", result.Amr);
        Assert.Contains("totp", result.Amr);
        Assert.True(result.EmailVerified);
        Assert.Equal(Email, result.Email);
    }

    private sealed class EnrollmentClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    public void Dispose() => Directory.Delete(_temp, true);
}
