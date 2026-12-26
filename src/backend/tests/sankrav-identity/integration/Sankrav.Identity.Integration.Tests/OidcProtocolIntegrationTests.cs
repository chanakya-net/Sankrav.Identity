using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OidcProtocolIntegrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Issuer = "https://accounts.sankrav.test";
    private const string StubWebRedirect = "https://stub.sankrav.test/signin-callback";
    private const string StubWebLogout = "https://stub.sankrav.test/signout-callback";
    private const string StubNativeRedirect = "https://stub.sankrav.test/native/callback";
    private const string RetailWebRedirect = "https://retail.sankrav.test:9443/api/identity/callback";
    private const string Password = "synthetic oidc phrase";

    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private string SecretsPath() => Path.Combine(_tempDir, $"host-{Guid.NewGuid():N}.json");

    internal static HttpClient CreateBrowserClient(WebApplicationFactory<Host.Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(Issuer),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

    internal static async Task<Guid> EnrollVerifiedEmailUserAsync(
        WebApplicationFactory<Host.Program> factory,
        string hostCs,
        string email,
        string displayName)
    {
        using var scope = factory.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var secrets = scope.ServiceProvider.GetRequiredService<AccountSecrets>();
        var origin = new RequestOrigin("portal", "oidc-test-net");
        var requested = await accounts.RequestAsync(
            new ProofRequest(ProofPurpose.Enrollment, email, origin, new Registration(displayName, "en", true), Password),
            CancellationToken.None);
        Assert.False(requested.IsError);

        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT payload FROM account_delivery WHERE challenge=@id", conn);
        cmd.Parameters.AddWithValue("id", requested.Value);
        var payload = Assert.IsType<byte[]>(await cmd.ExecuteScalarAsync());
        var code = secrets.Open(payload).Body.Split('\n')[0][^6..];

        var verified = await accounts.VerifyAsync(
            new Proof(requested.Value, ProofPurpose.Enrollment, code),
            origin,
            CancellationToken.None);
        Assert.False(verified.IsError);
        return verified.Value.Actor;
    }

    [Fact]
    public async Task WebConfidentialFlow_EnforcesTrustedDisplayNameClaimsBudgetsAndCookieReuse()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());

        var actorId = await EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "oidc.web@sankrav.test", "Oidc Web");
        var creds = factory.Services.GetRequiredService<IServiceCredentialProvider>();
        var stubSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        var retailSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "retail-web-local", default)).Value;
        var validator = new ReferenceIdTokenValidator(Issuer, fixture.RepoRoot);

        using var webBrowser = CreateBrowserClient(factory);
        foreach (var path in new[] { "/connect/register", "/register", "/oauth/register" })
        {
            using var body = new StringContent("{}");
            Assert.Equal(HttpStatusCode.NotFound, (await webBrowser.PostAsync(path, body)).StatusCode);
        }

        var jwks = await webBrowser.GetStringAsync("/.well-known/jwks");
        using var monitor = new CommandMonitor();
        Assert.Equal(HttpStatusCode.OK, (await webBrowser.GetAsync("/.well-known/openid-configuration")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await webBrowser.GetAsync("/.well-known/jwks")).StatusCode);
        monitor.Expect(QueryBudgets.OidcJwks);

        var stub = new StubOidcClient(webBrowser);
        var webPkce = StubOidcClient.CreatePkce();
        var webUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", StubWebRedirect, "openid profile email", "state-web-1", "nonce-web-1", webPkce.Challenge,
            ExtraQuery: "display_name=EvilPhishApp"));
        var (signInPage, signInLoc) = await stub.StartInteractiveAuthorizeAsync(webUrl);
        var signInHtml = await signInPage.Content.ReadAsStringAsync();
        Assert.Contains("Sankrav Stub Web", signInHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("EvilPhishApp", signInHtml, StringComparison.Ordinal);

        var (webCode, webState) = await stub.SignInAndAuthorizeAsync(
            signInLoc, signInHtml, "oidc.web@sankrav.test", Password, StubWebRedirect);
        Assert.Equal("state-web-1", webState);

        _ = monitor.Take();
        var webToken = await stub.RedeemCodeAsync(new RedeemParams(
            "stub-web", StubWebRedirect, webCode, webPkce.Verifier, stubSecret, UseBasicAuth: true));
        Assert.Equal(HttpStatusCode.OK, webToken.StatusCode);
        QueryBudgets.AssertWithinBudget("OidcCodeRedemptionWeb", monitor.Take(), QueryBudgets.OidcCodeRedemption);

        var webId = await validator.ValidateAsync(webToken.IdToken!, jwks, "stub-web", "nonce-web-1");
        Assert.NotNull(webId);
        Assert.Equal(actorId.ToString("D"), webId.Sub);
        Assert.Equal("Oidc Web", webId.Name);
        Assert.Equal("oidc.web@sankrav.test", webId.Email);
        Assert.True(webId.EmailVerified);
        Assert.Null(webId.PhoneNumber);

        await AssertNoNonCodeTokenRowsAsync(db.HostRuntimeConnectionString);
        await VerifySecondClientCookieReuseAsync(stub, monitor, validator, jwks, retailSecret, webId);
    }

    private static async Task VerifySecondClientCookieReuseAsync(
        StubOidcClient stub,
        CommandMonitor monitor,
        ReferenceIdTokenValidator validator,
        string jwks,
        string retailSecret,
        Contracts.IdentityResult firstWebId)
    {
        var warmPkce = StubOidcClient.CreatePkce();
        var warmUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "retail-web-local", RetailWebRedirect, "openid", "state-r-warm", "nonce-r-warm", warmPkce.Challenge));
        // Stage 5: first authorization to a second client explicitly passes through Continue As.
        var warmCode = await stub.ContinueAsAndAuthorizeAsync(warmUrl, RetailWebRedirect);
        _ = await stub.RedeemCodeAsync(
            new RedeemParams("retail-web-local", RetailWebRedirect, warmCode.Code, warmPkce.Verifier, retailSecret));

        var pkce = StubOidcClient.CreatePkce();
        var url = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "retail-web-local", RetailWebRedirect, "openid", "state-r-2", "nonce-r-2", pkce.Challenge));
        _ = monitor.Take();
        var (code, _) = await stub.AuthorizeWithCookieAsync(url, RetailWebRedirect);
        var authSqls = monitor.TakeWithSql();
        if (authSqls.Length > QueryBudgets.OidcAuthorizeWithCookie)
        {
            Console.WriteLine("AUTH_SQLS:\n" + string.Join("\n---\n", authSqls));
        }

        QueryBudgets.AssertWithinBudget("OidcAuthorizeWithCookie", authSqls.Length, QueryBudgets.OidcAuthorizeWithCookie);

        var token = await stub.RedeemCodeAsync(new RedeemParams("retail-web-local", RetailWebRedirect, code, pkce.Verifier, retailSecret));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var retailId = await validator.ValidateAsync(token.IdToken!, jwks, "retail-web-local", "nonce-r-2");
        Assert.NotNull(retailId);
        Assert.Equal(firstWebId.Sub, retailId.Sub);
        Assert.Equal(firstWebId.Sid, retailId.Sid);
        Assert.Null(retailId.Email);
    }

    [Fact]
    public async Task NativePublicFlowAndLogout_EnforceSubjectStabilityDistinctSessionAndPostLogoutAllowlist()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());

        _ = await EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "oidc.native@sankrav.test", "Native User");
        var creds = factory.Services.GetRequiredService<IServiceCredentialProvider>();
        var stubSecret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        var validator = new ReferenceIdTokenValidator(Issuer, fixture.RepoRoot);

        using var webBrowser = CreateBrowserClient(factory);
        var jwks = await webBrowser.GetStringAsync("/.well-known/jwks");
        var webStub = new StubOidcClient(webBrowser);
        var webPkce = StubOidcClient.CreatePkce();
        var (wp, wl) = await webStub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", StubWebRedirect, "openid", "st-w", "nc-w", webPkce.Challenge)));
        var (wCode, _) = await webStub.SignInAndAuthorizeAsync(
            wl, await wp.Content.ReadAsStringAsync(), "oidc.native@sankrav.test", Password, StubWebRedirect);
        var wTok = await webStub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, wCode, webPkce.Verifier, stubSecret));
        var webId = await validator.ValidateAsync(wTok.IdToken!, jwks, "stub-web", "nc-w");
        Assert.NotNull(webId);

        using var nativeBrowser = CreateBrowserClient(factory);
        var nativeStub = new StubOidcClient(nativeBrowser);
        var nativePkce = StubOidcClient.CreatePkce();
        var nativeUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-native", StubNativeRedirect, "openid profile", "st-n", "nc-n", nativePkce.Challenge));
        var (np, nl) = await nativeStub.StartInteractiveAuthorizeAsync(nativeUrl);
        var (nCode, _) = await nativeStub.SignInAndAuthorizeAsync(
            nl, await np.Content.ReadAsStringAsync(), "oidc.native@sankrav.test", Password, StubNativeRedirect);

        using var monitor = new CommandMonitor();
        var nTok = await nativeStub.RedeemCodeAsync(new RedeemParams("stub-native", StubNativeRedirect, nCode, nativePkce.Verifier));
        Assert.Equal(HttpStatusCode.OK, nTok.StatusCode);
        QueryBudgets.AssertWithinBudget("OidcCodeRedemptionNative", monitor.Take(), QueryBudgets.OidcCodeRedemption);

        var nativeId = await validator.ValidateAsync(nTok.IdToken!, jwks, "stub-native", "nc-n");
        Assert.NotNull(nativeId);
        Assert.Equal(webId.Sub, nativeId.Sub);
        Assert.NotEqual(webId.Sid, nativeId.Sid);

        var badLogout = await webBrowser.GetAsync("/connect/logout?post_logout_redirect_uri=https://evil.example/out");
        Assert.Equal(HttpStatusCode.BadRequest, badLogout.StatusCode);
        Assert.Null(badLogout.Headers.Location);

        using var confirmation = await LogoutConfirmation.SubmitAsync(webBrowser,
            $"/connect/logout?post_logout_redirect_uri={Uri.EscapeDataString(StubWebLogout)}&state=bye-1&client_id=stub-web");
        using var okLogout = await webBrowser.GetAsync(confirmation.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, okLogout.StatusCode);
        Assert.Contains("state=bye-1", okLogout.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.StartsWith(StubWebLogout, okLogout.Headers.Location?.AbsoluteUri ?? string.Empty, StringComparison.Ordinal);

        _ = monitor.Take();
        var afterLogout = await webBrowser.GetAsync(StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", StubWebRedirect, "openid", "st-after", "nc-after", webPkce.Challenge)));
        Assert.Equal(HttpStatusCode.Redirect, afterLogout.StatusCode);
        Assert.StartsWith("/Account/SignIn", afterLogout.Headers.Location?.OriginalString ?? string.Empty, StringComparison.Ordinal);
        QueryBudgets.AssertWithinBudget("OidcAuthorizeNoCookie", monitor.Take(), QueryBudgets.OidcAuthorizeNoCookie);
    }

    [Fact]
    public async Task ClientRegistrySeeder_IsSingleBatchIdempotentAndCliCannotMutateClients()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        var counter = new QueryCountInterceptor();
        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(db.DeployerConnectionString, npgsql => npgsql.MigrationsAssembly("Sankrav.Identity.Migrations"))
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
            .AddInterceptors(counter)
            .Options;

        await using var ctx = new IdentityDbContext(options);
        var seeder = new ClientRegistrySeeder(ctx, TimeProvider.System);

        counter.Reset();
        var first = await seeder.SeedEnvironmentAsync("local", "system:test", CancellationToken.None);
        Assert.False(first.IsError);
        Assert.Equal(6, first.Value);
        QueryBudgets.AssertWithinBudget("ClientRegistrySeedBatch", counter.Count, QueryBudgets.OidcRegistrySeedBatch);

        var before = await ctx.ClientRegistrations
            .OrderBy(c => c.ClientId)
            .Select(c => new { c.ClientId, c.UpdatedAtUtc })
            .ToListAsync();
        await Task.Delay(50);
        var second = await seeder.SeedEnvironmentAsync("local", "system:test", CancellationToken.None);
        Assert.False(second.IsError);
        var after = await ctx.ClientRegistrations
            .OrderBy(c => c.ClientId)
            .Select(c => new { c.ClientId, c.UpdatedAtUtc })
            .ToListAsync();
        Assert.Equal(before, after);

        var priorConn = Environment.GetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION");
        var badSeedFile = Path.Combine(Path.GetTempPath(), $"sankrav-bad-seed-{Guid.NewGuid():N}.json");
        await File.WriteAllTextAsync(badSeedFile, "[]");
        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", db.DeployerConnectionString);
        try
        {
            Assert.Equal(2, await Migrations.Program.Main(["seed-clients", "--env", "local"]));
            Assert.Equal(2, await Migrations.Program.Main(["seed-clients", "--env", "local", "--file", badSeedFile]));
            Assert.Equal(0, await Migrations.Program.Main(["list-clients"]));
            Assert.Equal(2, await Migrations.Program.Main(["set-client-disabled", "stub-web", "true", "--reason", "CLI drill"]));
            Assert.False((await ctx.ClientRegistrations.SingleAsync(c => c.ClientId == "stub-web")).Disabled);
            Assert.Equal(2, await Migrations.Program.Main(["set-client-disabled", "stub-web"]));
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", priorConn);
            File.Delete(badSeedFile);
        }

        Assert.Equal(1, await Migrations.DatabaseOperations.SetClientDisabledAsync(ctx, "unknown-client", true, "missing"));
        Assert.Equal(2, await Migrations.DatabaseOperations.SetClientDisabledAsync(ctx, "stub-web", true, ""));
        var now = DateTimeOffset.UtcNow;
        Assert.True(ClientRegistrySeeder.ParseAndValidate("", "local", "test", now).IsError);
        Assert.True(ClientRegistrySeeder.ParseAndValidate("{bad", "local", "test", now).IsError);
        Assert.True(ClientRegistrySeeder.ParseAndValidate("[]", "local", "test", now).IsError);
        Assert.True(ClientRegistrySeeder.ParseAndValidate(
            "[{\"applicationId\":\"\",\"clientId\":\"x\"}]", "local", "test", now).IsError);
    }

    private static async Task AssertNoNonCodeTokenRowsAsync(string hostCs)
    {
        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT count(*) FROM public.\"OpenIddictTokens\" WHERE \"Type\" <> @code_type",
            conn);
        cmd.Parameters.AddWithValue(
            "code_type",
            OpenIddict.Abstractions.OpenIddictConstants.TokenTypeIdentifiers.Private.AuthorizationCode);
        Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
    }
}
