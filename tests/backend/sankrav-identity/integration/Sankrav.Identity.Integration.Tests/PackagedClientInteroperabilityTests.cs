using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PackagedClientInteroperabilityTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Issuer = "https://accounts.sankrav.test";
    private const string Callback = "https://stub.sankrav.test/signin-callback";
    private const string Password = "synthetic oidc phrase";
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MfaAuthorizationCallbackRedemptionAndHeldProductStatusUseExactProviderProtocol(bool runtimeBinding)
    {
        var secrets = Path.Combine(_tempDir, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        var subject = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "sdk-test@sankrav.test", "SDK Test");
        using var enrollmentBrowser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(enrollmentBrowser, "sdk-test@sankrav.test", Password);
        var recovery = (await EnrollAuthenticatorAsync(enrollmentBrowser))[0];
        using var bindings = new SyntheticBindings();
        using var provider = BuildClientProvider(host, runtimeBinding ? bindings : null);
        using var scope = provider.CreateScope();
        var runtime = scope.ServiceProvider.GetService<IdentityRuntime>();
        if (runtime != null)
        {
            await runtime.RefreshAsync(default);
            Assert.Empty(runtime.Active);
            await bindings.AssignAsync(host.Services.GetRequiredService<IServiceCredentialProvider>());
            await runtime.RefreshAsync(default);
            Assert.Single(runtime.Active);
        }
        var protocol = runtime?.Active.Single().Protocol ?? scope.ServiceProvider.GetRequiredService<IIdentityProtocolClient>();
        var products = runtime?.Active.Single().ProductClient ?? scope.ServiceProvider.GetRequiredService<IProductIdentityClient>();
        var identity = await CompleteMfaAsync(protocol, host, recovery);
        Assert.Equal(subject.ToString("D"), identity.Sub);
        Assert.Contains("mfa", identity.Amr);
        Assert.NotEmpty(identity.Sid);
        Assert.Null(identity.Email);
        var binding = new Binding(identity.Sub, identity.Sid);
        var status = await products.CheckAsync(new StatusRequest([binding]), default);
        Assert.True(Assert.Single(status.Items).Active);
        if (runtime != null)
        {
            await runtime.ReportSmokeAsync(runtime.Active.Single(), true, default);
            Assert.True(bindings.Smoke);
        }
        await AssertHeldAndDisabledAsync(db.DeployerConnectionString, products, binding);
    }

    private static async Task<IdentityResult> CompleteMfaAsync(
        IIdentityProtocolClient protocol, IdentityHostFactory host, string recovery)
    {
        var pkce = StubOidcClient.CreatePkce();
        var request = new AuthorizationRequest("sdk-state", "sdk-nonce", pkce.Verifier, true);
        var url = await protocol.CreateAuthorizationAsync(request, default);
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await AssertErrorCallbackIssuerAsync(browser, url);
        var code = await SignInWithRecoveryAsync(browser, url, recovery);
        return await protocol.RedeemAsync(new CodeRedemption(code, request.Nonce, pkce.Verifier), default);
    }

    private static async Task AssertErrorCallbackIssuerAsync(HttpClient browser, Uri authorizeUrl)
    {
        var query = QueryHelpers.ParseQuery(authorizeUrl.Query)
            .ToDictionary(x => x.Key, x => (string?)x.Value.ToString(), StringComparer.Ordinal);
        query["prompt"] = "none";
        query.Remove("max_age");
        var errorUri = QueryHelpers.AddQueryString(authorizeUrl.GetLeftPart(UriPartial.Path), query);
        using var response = await browser.GetAsync(errorUri);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = Assert.IsType<Uri>(response.Headers.Location);
        Assert.StartsWith(Callback, location.AbsoluteUri, StringComparison.Ordinal);
        var result = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal(Issuer, result["iss"].ToString());
        Assert.NotEmpty(result["error"].ToString());
    }

    internal static async Task<string[]> EnrollAuthenticatorAsync(HttpClient browser)
    {
        var html = await browser.GetStringAsync("/Account/Security");
        using var start = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
        });
        using var begun = await browser.PostAsync("/Account/Security?handler=BeginMfa", start);
        begun.EnsureSuccessStatusCode();
        var form = await begun.Content.ReadAsStringAsync();
        var key = PortalMfaAndSecurityIntegrationTests.ExtractSetupKey(form);
        using var confirm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(form),
            ["enrollmentToken"] = PortalMfaAndSecurityIntegrationTests.ExtractInputValue(form, "enrollmentToken"),
            ["code"] = PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, DateTimeOffset.UtcNow),
        });
        using var response = await browser.PostAsync("/Account/Security?handler=ConfirmMfa", confirm);
        response.EnsureSuccessStatusCode();
        return PortalMfaAndSecurityIntegrationTests.ExtractRecoveryCodes(await response.Content.ReadAsStringAsync());
    }

    internal static async Task<string> SignInWithRecoveryAsync(HttpClient browser, Uri authorizeUrl, string recovery)
    {
        var stub = new StubOidcClient(browser);
        var (page, location) = await stub.StartInteractiveAuthorizeAsync(authorizeUrl.AbsoluteUri);
        var returnUrl = QueryHelpers.ParseQuery(new Uri(new Uri(Issuer), location).Query)["returnUrl"].ToString();
        using var password = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(await page.Content.ReadAsStringAsync()),
            ["returnUrl"] = returnUrl,
            ["identifier"] = "sdk-test@sankrav.test",
            ["password"] = Password,
        });
        using var post = await browser.PostAsync(location, password);
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);
        var mfaLocation = post.Headers.Location!.OriginalString;
        var mfaPage = await browser.GetStringAsync(mfaLocation);
        using var second = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(mfaPage),
            ["returnUrl"] = returnUrl,
            ["recoveryCode"] = recovery,
        });
        using var completed = await browser.PostAsync("/Account/VerifyAdditional?handler=Recovery", second);
        Assert.Equal(HttpStatusCode.Redirect, completed.StatusCode);
        using var callback = await browser.GetAsync(completed.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        var claims = QueryHelpers.ParseQuery(callback.Headers.Location!.Query);
        Assert.Equal(Issuer, claims["iss"].ToString());
        Assert.Equal("sdk-state", claims["state"].ToString());
        return claims["code"].ToString();
    }

    private static async Task AssertHeldAndDisabledAsync(string owner, IProductIdentityClient products, Binding binding)
    {
        await using var conn = new NpgsqlConnection(owner);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE identity_client_registrations SET admission_held=true WHERE product='stub'";
        await cmd.ExecuteNonQueryAsync();
        Assert.True(Assert.Single((await products.CheckAsync(new StatusRequest([binding]), default)).Items).Active);
        var link = new Signal(Guid.NewGuid().ToString("D"), binding.Sub, "LinkEstablished");
        Assert.True((await products.SignalAsync(link, default)).Committed);
        // Disable both stub registrations so no active client remains. This is a retirement, not an admission hold.
        cmd.CommandText = """
            UPDATE identity_client_registrations SET disabled=true WHERE product='stub';
            SELECT pg_notify('identity_client_registry_changed','*')
            """;
        await cmd.ExecuteNonQueryAsync();
        await Task.Delay(250);
        var denied = await Assert.ThrowsAsync<IdentityClientException>(() =>
            products.CheckAsync(new StatusRequest([binding]), default));
        Assert.Equal(401, denied.StatusCode);
    }

    private static ServiceProvider BuildClientProvider(IdentityHostFactory host, SyntheticBindings? bindings)
    {
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Issuer"] = Issuer,
            ["Product"] = "stub",
            ["ClientId"] = "stub-web",
            ["PublicOrigin"] = "https://stub.sankrav.test",
            ["CallbackPath"] = "/signin-callback",
            ["CredentialReferences:Redemption"] = "identity--code-redemption--stub-web",
            ["CredentialReferences:Status"] = "identity--status-query--stub",
            ["CredentialReferences:Signals"] = "identity--product-signal--stub",
            ["CredentialReferences:Delivery"] = "identity--event-delivery--stub",
        }).Build();
        var services = new ServiceCollection();
        if (bindings == null)
        {
            services.AddSankravIdentityClient(settings);
            services.AddSingleton<IIdentityCredentialSource>(
                new LocalCredentialSource(host.Services.GetRequiredService<IServiceCredentialProvider>()));
        }
        else
        {
            services.AddSingleton(TimeProvider.System);
            services.AddSingleton(SyntheticBindings.Trust);
            services.AddSingleton<IdentityRuntime>();
            services.AddHttpClient("SankravBinding").ConfigurePrimaryHttpMessageHandler(() => bindings);
        }
        services.AddHttpClient("SankravIdentity").ConfigurePrimaryHttpMessageHandler(host.Server.CreateHandler);
        return services.BuildServiceProvider();
    }

    private sealed class SyntheticBindings : HttpMessageHandler
    {
        internal static readonly IdentityBindingTrust Trust = new(
            Issuer, "https://binding.synthetic.test", "test-app", ["https://stub.sankrav.test"], "https://receiver.synthetic.test")
        {
            CallbackPath = "/signin-callback",
            LogoutReturnPath = "/signout-callback"
        };
        internal bool Smoke { get; private set; }
        private readonly Guid _candidateId = Guid.NewGuid();
        private readonly Dictionary<string, string> _secrets = [];

        internal async Task AssignAsync(IServiceCredentialProvider credentials)
        {
            var source = new LocalCredentialSource(credentials);
            foreach (var part in new[] { "code-redemption--stub-web", "status-query--stub", "product-signal--stub" })
            {
                var name = "identity--" + part;
                _secrets[name] = await source.GetAsync(name, default);
            }
            _secrets["identity--event-delivery--stub"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (_secrets.Count == 0)
            {
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }
            if (path == "/binding")
            {
                var profile = new
                {
                    candidateId = _candidateId,
                    Trust.Workload,
                    generation = 1L,
                    active = true,
                    issuer = Issuer,
                    product = "stub",
                    clientId = "stub-web",
                    redirectUri = Callback,
                    logoutUri = Trust.PublicOrigins[0] + Trust.LogoutReturnPath,
                    eventEndpoint = Trust.ReceiverOrigin + Trust.EventPath,
                    backchannelLogoutUri = Trust.ReceiverOrigin + Trust.BackchannelPath,
                    scopes = new[] { "openid" },
                    invitations = false,
                    eventConfirmation = false,
                    versions = _secrets.ToDictionary(p => p.Key, p => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(p.Value))))
                };
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new[] { profile }) };
            }
            if (path.EndsWith("/ack", StringComparison.Ordinal))
            {
                var body = await request.Content!.ReadFromJsonAsync<JsonElement>(cancellationToken);
                Smoke = body.GetProperty("smoke").ValueKind == JsonValueKind.True;
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(_secrets[request.RequestUri.Segments[^1]]) };
        }
    }

    private sealed class LocalCredentialSource(IServiceCredentialProvider credentials) : IIdentityCredentialSource
    {
        public async ValueTask<string> GetAsync(string reference, CancellationToken cancellationToken)
        {
            var purpose = reference.Contains("--code-redemption--", StringComparison.Ordinal) ? ServiceCredentialPurpose.CodeRedemption
                : reference.Contains("--status-query--", StringComparison.Ordinal) ? ServiceCredentialPurpose.StatusQuery
                : ServiceCredentialPurpose.ProductSignal;
            return (await credentials.GetCredentialAsync(purpose, purpose == ServiceCredentialPurpose.CodeRedemption ? "stub-web" : "stub",
                cancellationToken)).Value;
        }
    }

    public void Dispose() => Directory.Delete(_tempDir, recursive: true);
}
