using System.Net;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class MfaEnrollmentReauthTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Issuer = "https://accounts.sankrav.test";
    private const string Callback = "https://stub.sankrav.test/signin-callback";
    private const string Email = "mandated-mfa@sankrav.test";
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;

    [Theory]
    [InlineData(0)]
    [InlineData(9)]
    public async Task MandatoryEnrollmentCarriesFreshChallengeAndUpdatesAuthenticationTimeWithoutSecondLogin(int subMicrosecondTicks)
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: secrets);
        await using var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        var challengeTime = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddTicks(subMicrosecondTicks);
        var clock = new FixedClock(challengeTime);
        using var host = root.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(clock)));
        var subject = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, Email, "MFA User");
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE identity_feature_switches SET enabled=true WHERE name='mfa_customer_mandatory'";
        Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var pkce = StubOidcClient.CreatePkce();
        var authorize = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", Callback, "openid", "mfa-state", "mfa-nonce", pkce.Challenge,
            ExtraQuery: "max_age=0&prompt=login&acr_values=mfa"));
        var returnUrl = await SignInAndReachSecurityAsync(browser, authorize, clock);
        cmd.CommandText = "SELECT auth_time_utc FROM identity_provider_sessions WHERE actor=@actor";
        cmd.Parameters.AddWithValue("actor", subject);
        var primaryTime = (DateTime)(await cmd.ExecuteScalarAsync())!;
        Assert.True(primaryTime > challengeTime.UtcDateTime);
        clock.Advance(TimeSpan.FromSeconds(2));
        await CompleteEnrollmentAsync(browser, returnUrl, clock.GetUtcNow());
        var mfaTime = (DateTime)(await cmd.ExecuteScalarAsync())!;
        Assert.True(mfaTime > primaryTime);

        await VerifyRedemptionAsync(host, browser, pkce, returnUrl, mfaTime);
    }

    private async Task VerifyRedemptionAsync(
        WebApplicationFactory<Host.Program> host,
        HttpClient browser,
        PkceChallenge pkce,
        string returnUrl,
        DateTime mfaTime)
    {
        using var fulfilled = await browser.GetAsync(returnUrl);
        Assert.Equal(HttpStatusCode.Redirect, fulfilled.StatusCode);
        var callback = Assert.IsType<Uri>(fulfilled.Headers.Location);
        Assert.StartsWith(Callback, callback.AbsoluteUri, StringComparison.Ordinal);
        var code = QueryHelpers.ParseQuery(callback.Query)["code"].ToString();
        Assert.NotEmpty(code);
        var secret = (await host.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        var exchanged = await new StubOidcClient(browser).RedeemCodeAsync(new RedeemParams(
            "stub-web", Callback, code, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);
        var validator = new ReferenceIdTokenValidator(Issuer, fixture.RepoRoot);
        var jwks = await browser.GetStringAsync("/.well-known/jwks");
        var identity = await validator.ValidateAsync(exchanged.IdToken!, jwks, "stub-web", "mfa-nonce");
        Assert.NotNull(identity);
        Assert.Contains("mfa", identity.Amr);
        Assert.Equal(new DateTimeOffset(mfaTime).ToUnixTimeSeconds(), identity.AuthTime);
    }

    private static async Task<string> SignInAndReachSecurityAsync(HttpClient browser, string authorize, FixedClock clock)
    {
        var stub = new StubOidcClient(browser);
        var (page, location) = await stub.StartInteractiveAuthorizeAsync(authorize);
        var returnUrl = QueryHelpers.ParseQuery(new Uri(new Uri(Issuer), location).Query)["returnUrl"].ToString();
        using var password = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(await page.Content.ReadAsStringAsync()),
            ["returnUrl"] = returnUrl,
            ["identifier"] = Email,
            ["password"] = "synthetic oidc phrase",
        });
        // The challenge keeps .NET ticks, but PostgreSQL stores session timestamps in whole microseconds.
        // Model the password submission after the challenge even at the precision boundary.
        clock.Advance(TimeSpan.FromMicroseconds(1));
        using var signed = await browser.PostAsync(location, password);
        Assert.Equal(HttpStatusCode.Redirect, signed.StatusCode);
        using var mfa = await browser.GetAsync(signed.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, mfa.StatusCode);
        var security = mfa.Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/Security?", security, StringComparison.Ordinal);
        return QueryHelpers.ParseQuery(new Uri(new Uri(Issuer), security).Query)["returnUrl"].ToString();
    }

    private static async Task CompleteEnrollmentAsync(HttpClient browser, string returnUrl, DateTimeOffset now)
    {
        var security = "/Account/Security?returnUrl=" + Uri.EscapeDataString(returnUrl);
        var html = await browser.GetStringAsync(security);
        using var begin = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["ReturnUrl"] = returnUrl,
        });
        using var started = await browser.PostAsync("/Account/Security?handler=BeginMfa", begin);
        started.EnsureSuccessStatusCode();
        var form = await started.Content.ReadAsStringAsync();
        var key = PortalMfaAndSecurityIntegrationTests.ExtractSetupKey(form);
        using var confirm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(form),
            ["ReturnUrl"] = returnUrl,
            ["enrollmentToken"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(form, "enrollmentToken"),
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, now),
        });
        using var completed = await browser.PostAsync("/Account/Security?handler=ConfirmMfa", confirm);
        completed.EnsureSuccessStatusCode();
        Assert.Equal(10, PortalMfaAndSecurityIntegrationTests.ExtractRecoveryCodes(await completed.Content.ReadAsStringAsync()).Length);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
        internal void Advance(TimeSpan amount) => now += amount;
    }

    public void Dispose() => Directory.Delete(_temp, recursive: true);
}
