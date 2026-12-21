using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Controllers;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OidcSecurityAndKeyRotationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Issuer = "https://accounts.sankrav.test";
    private const string StubWebRedirect = "https://stub.sankrav.test/signin-callback";
    private const string StubNativeRedirect = "https://stub.sankrav.test/native/callback";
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

    private static async Task<(StubOidcClient Stub, HttpClient Browser, string StubSecret, Guid ActorId)> SetupSignedInWebAsync(
        IdentityHostFactory factory,
        string hostCs,
        string email)
    {
        var actorId = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(factory, hostCs, email, "Sec User");
        var creds = factory.Services.GetRequiredService<IServiceCredentialProvider>();
        var secret = (await creds.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        var browser = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var stub = new StubOidcClient(browser);
        var pkce = StubOidcClient.CreatePkce();
        var (page, loc) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "init-s", "init-n", pkce.Challenge)));
        var (code, _) = await stub.SignInAndAuthorizeAsync(
            loc, await page.Content.ReadAsStringAsync(), email, Password, StubWebRedirect);
        var initTok = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, code, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, initTok.StatusCode);
        return (stub, browser, secret, actorId);
    }

    [Fact]
    public async Task ProtocolNegatives_RejectInvalidParamsWrongVerifierReplayAndConcurrentRedemption()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        var (stub, browser, secret, _) = await SetupSignedInWebAsync(factory, db.HostRuntimeConnectionString, "neg@sankrav.test");
        using var _ = browser;

        var pkce = StubOidcClient.CreatePkce();
        var badRedirect = await browser.GetAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", "https://evil.example/cb", "openid", "s1", "n1", pkce.Challenge)));
        Assert.Equal(HttpStatusCode.BadRequest, badRedirect.StatusCode);
        Assert.Null(badRedirect.Headers.Location);
        Assert.Contains("invalid_proof", await badRedirect.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s1", "n1", pkce.Challenge, "plain")))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "", "n1", pkce.Challenge)))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s1", "", pkce.Challenge)))).StatusCode);
        var implicitUrl = "/connect/authorize?response_type=token&client_id=stub-web"
            + $"&redirect_uri={Uri.EscapeDataString(StubWebRedirect)}&scope=openid&state=s&nonce=n";
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(implicitUrl)).StatusCode);

        var badGrant = await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, "x", pkce.Verifier, secret, GrantType: "password"));
        Assert.Equal(HttpStatusCode.BadRequest, badGrant.StatusCode);
        Assert.Equal("unsupported_grant_type", badGrant.Error);
        Assert.Equal(ProtocolErrorMapper.InvalidProof, badGrant.ProblemCode);
        Assert.False(string.IsNullOrWhiteSpace(badGrant.TraceId));

        var (codeBadVer, _) = await stub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-bv", "n-bv", pkce.Challenge)), StubWebRedirect);
        var wrongVer = await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeBadVer, "wrong-verifier-value-1234567890", secret));
        Assert.Equal(HttpStatusCode.BadRequest, wrongVer.StatusCode);
        var retryAfterBadVer = await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeBadVer, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.BadRequest, retryAfterBadVer.StatusCode);

        var (codeSec, _) = await stub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-sec", "n-sec", pkce.Challenge)), StubWebRedirect);
        var badSecret = await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeSec, pkce.Verifier, "wrong-secret"));
        Assert.Equal(HttpStatusCode.Unauthorized, badSecret.StatusCode);
        Assert.Equal(ProtocolErrorMapper.InvalidClient, badSecret.ProblemCode);

        var pubWithSecret = await stub.RedeemCodeAsync(
            new RedeemParams("stub-native", StubNativeRedirect, codeSec, pkce.Verifier, "unwanted"));
        Assert.Equal(HttpStatusCode.Unauthorized, pubWithSecret.StatusCode);

        await VerifyReplayAndConcurrencyAsync(factory, stub, db.HostRuntimeConnectionString, secret);
    }

    private static async Task VerifyReplayAndConcurrencyAsync(
        IdentityHostFactory factory,
        StubOidcClient stub,
        string hostCs,
        string secret)
    {
        var pkce = StubOidcClient.CreatePkce();
        var (code, _) = await stub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-rep", "n-rep", pkce.Challenge)), StubWebRedirect);
        var first = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, code, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        using var monitor = new CommandMonitor();
        var replay = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, code, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.Equal("invalid_grant", replay.Error);
        QueryBudgets.AssertWithinBudget("OidcCodeReplay", monitor.Take(), QueryBudgets.OidcCodeReplay);

        await using (var conn = new NpgsqlConnection(hostCs))
        {
            await conn.OpenAsync();
            await using var revokedAuth = new NpgsqlCommand(
                "SELECT count(*) FROM public.\"OpenIddictAuthorizations\" WHERE \"Status\" = 'revoked'",
                conn);
            Assert.True(Convert.ToInt64(await revokedAuth.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) >= 1);

            await using var auditCmd = new NpgsqlCommand(
                "SELECT outcome FROM public.account_audit WHERE method = 'oidc_token' ORDER BY recorded DESC LIMIT 1",
                conn);
            var outcome = Convert.ToString(await auditCmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) ?? "";
            Assert.StartsWith("replay:stub-web:", outcome, StringComparison.Ordinal);
            Assert.DoesNotContain(code, outcome, StringComparison.Ordinal);
            Assert.DoesNotContain(pkce.Verifier, outcome, StringComparison.Ordinal);
        }

        var (raceStub, raceBrowser, _, _) = await SetupSignedInWebAsync(factory, hostCs, "race2@sankrav.test");
        using var __ = raceBrowser;
        var racePkce = StubOidcClient.CreatePkce();
        var (raceCode, _) = await raceStub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-race", "n-race", racePkce.Challenge)), StubWebRedirect);
        var parallel = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ =>
            raceStub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, raceCode, racePkce.Verifier, secret))));
        Assert.Equal(1, parallel.Count(r => r.StatusCode == HttpStatusCode.OK));
        Assert.Equal(5, parallel.Count(r => r.StatusCode != HttpStatusCode.OK));
    }

    [Fact]
    public async Task SecurityRevisionRaceAndInFlightClientDisable_BlockStaleRedemption()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        // Count only the two admission requests. The asynchronous LISTEN refresh can otherwise
        // race the process-wide Npgsql listener. Admission must still fail without notifications.
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor(),
            enableRegistryNotifications: false);
        var (stub, browser, secret, actorId) = await SetupSignedInWebAsync(factory, db.HostRuntimeConnectionString, "race@sankrav.test");
        using var _ = browser;

        var pkceA12 = StubOidcClient.CreatePkce();
        var (codeA12, _) = await stub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-a12", "n-a12", pkceA12.Challenge)), StubWebRedirect);

        await using (var conn = new NpgsqlConnection(db.HostRuntimeConnectionString))
        {
            await conn.OpenAsync();
            const string bumpSql =
                "UPDATE public.\"AspNetUsers\" SET security_revision = security_revision + 1, "
                + "\"SecurityStamp\" = 'STAMP-NEW' WHERE \"Id\" = @id";
            await using var bump = new NpgsqlCommand(bumpSql, conn);
            bump.Parameters.AddWithValue("id", actorId);
            Assert.Equal(1, await bump.ExecuteNonQueryAsync());
        }

        var staleRedeem = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, codeA12, pkceA12.Verifier, secret));
        Assert.Equal(HttpStatusCode.BadRequest, staleRedeem.StatusCode);
        Assert.Equal(ProtocolErrorMapper.StaleEvidence, staleRedeem.ProblemCode);

        var creds = factory.Services.GetRequiredService<IServiceCredentialProvider>();
        var adminKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.PlatformAdmin, "host", default)).Value;

        var pkceDisable = StubOidcClient.CreatePkce();
        var (p2, l2) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-dis", "n-dis", pkceDisable.Challenge)));
        var (inFlightCode, _) = await stub.SignInAndAuthorizeAsync(
            l2, await p2.Content.ReadAsStringAsync(), "race@sankrav.test", Password, StubWebRedirect);

        var disableResp = await SendAdminAsync(
            browser, HttpMethod.Put, "/internal/platform/clients/stub-web/disabled", adminKey,
            new UpdateClientDisabledRequest(true, "Emergency drill"));
        Assert.Equal(HttpStatusCode.OK, disableResp.StatusCode);

        using var monitor = new CommandMonitor();
        var blockedToken = await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, inFlightCode, pkceDisable.Verifier, secret));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, blockedToken.StatusCode);
        Assert.Equal(ProtocolErrorMapper.Unavailable, blockedToken.ProblemCode);
        var blockedAuth = await browser.GetAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-dis2", "n-dis2", pkceDisable.Challenge)));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, blockedAuth.StatusCode);
        QueryBudgets.AssertWithinBudget("OidcDisabledClient", monitor.Take(), QueryBudgets.OidcDisabledClient);
    }

    [Fact]
    public async Task KeyRotationAndEmergencyKeyDenial_PreserveOverlapAndRejectDeniedKeys()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await ProvisionExtraSigningKeysAsync(secretsPath, "kid-local-2026-02", "kid-local-2026-03");

        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        var (stub, browser, secret, _) = await SetupSignedInWebAsync(factory, db.HostRuntimeConnectionString, "rot@sankrav.test");
        using var _ = browser;

        var creds = factory.Services.GetRequiredService<IServiceCredentialProvider>();
        var adminKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.PlatformAdmin, "host", default)).Value;
        var validator = new ReferenceIdTokenValidator(Issuer, fixture.RepoRoot);

        var tok1 = await IssueTokenAsync(stub, secret, "s-k1", "n-k1");
        Assert.Equal("kid-local-2026-01", ReadKid(tok1));

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            browser, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-02/register-next", adminKey)).StatusCode);
        var jwksNext = await browser.GetStringAsync("/.well-known/jwks");
        Assert.Contains("kid-local-2026-01", jwksNext, StringComparison.Ordinal);
        Assert.Contains("kid-local-2026-02", jwksNext, StringComparison.Ordinal);

        // Overlap window (24h default) rejects immediate promote without force; force=true overrides for drill.
        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            browser, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-02/promote", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            browser, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-02/promote?force=true", adminKey)).StatusCode);
        var tok2 = await IssueTokenAsync(stub, secret, "s-k2", "n-k2");
        Assert.Equal("kid-local-2026-02", ReadKid(tok2));

        var jwksOverlap = await browser.GetStringAsync("/.well-known/jwks");
        Assert.NotNull(await validator.ValidateAsync(tok1, jwksOverlap, "stub-web", "n-k1"));
        Assert.NotNull(await validator.ValidateAsync(tok2, jwksOverlap, "stub-web", "n-k2"));

        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            browser, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-01/retire", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            browser, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-01/retire?force=true", adminKey)).StatusCode);
        Assert.DoesNotContain("kid-local-2026-01", await browser.GetStringAsync("/.well-known/jwks"), StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            browser, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-03/register-next", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            browser, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-02/deny", adminKey,
            new DenyKeyRequest("kid-local-2026-03"))).StatusCode);

        var jwksAfterDeny = await browser.GetStringAsync("/.well-known/jwks");
        Assert.DoesNotContain("kid-local-2026-02", jwksAfterDeny, StringComparison.Ordinal);
        Assert.Contains("kid-local-2026-03", jwksAfterDeny, StringComparison.Ordinal);
        Assert.Null(await validator.ValidateAsync(tok2, jwksAfterDeny, "stub-web", "n-k2"));

        await AssertDeniedKeyCannotBeReinstatedAsync(db.HostRuntimeConnectionString, "kid-local-2026-02");
    }

    private static async Task ProvisionExtraSigningKeysAsync(string secretsPath, params string[] keyIds)
    {
        var json = await File.ReadAllTextAsync(secretsPath);
        var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(json)!;
        foreach (var id in keyIds)
        {
            dict[$"{SecretStoreKeyMaterialProvider.SigningKeyPrefix}{id}"] = SecretStoreKeyMaterialProvider.GenerateRsaPem();
        }

        await File.WriteAllTextAsync(secretsPath, JsonSerializer.Serialize(dict));
    }

    private static async Task<string> IssueTokenAsync(StubOidcClient stub, string secret, string state, string nonce)
    {
        var pkce = StubOidcClient.CreatePkce();
        var (code, _) = await stub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", state, nonce, pkce.Challenge)), StubWebRedirect);
        var tok = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, code, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, tok.StatusCode);
        return tok.IdToken!;
    }

    private static string ReadKid(string jwt) => new JsonWebTokenHandler().ReadJsonWebToken(jwt).Kid;

    private static async Task AssertDeniedKeyCannotBeReinstatedAsync(string hostCs, string keyId)
    {
        await using var conn = new NpgsqlConnection(hostCs);
        await conn.OpenAsync();
        await using var reinstate = new NpgsqlCommand(
            "UPDATE public.identity_key_references SET state = 'Current' WHERE key_id = @id",
            conn);
        reinstate.Parameters.AddWithValue("id", keyId);
        await Assert.ThrowsAsync<PostgresException>(() => reinstate.ExecuteNonQueryAsync());
    }

    [Fact]
    public async Task ClientRegistryCache_EnforcesEntryCapAndTtlExpiryFallbackWhenNotificationsBlocked()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var rootFactory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var factory = rootFactory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("OidcServer:ClientCacheMaxEntries", "3");
            builder.UseSetting("OidcServer:ClientCacheTtlSeconds", "1");
            builder.UseSetting("OidcServer:EnableRegistryNotifications", "false");
        });
        _ = factory.CreateClient();

        var cache = factory.Services.GetRequiredService<Infrastructure.Oidc.ClientRegistryCache>();
        Assert.NotNull(await cache.FindByClientIdAsync("messages-sim-web-local", default));
        Assert.NotNull(await cache.FindByClientIdAsync("garage-web-local", default));
        Assert.NotNull(await cache.FindByClientIdAsync("stub-web", default));
        Assert.Contains(await cache.GetActiveClientsAsync(default), c => c.ClientId == "stub-web");
        Assert.True(cache.CachedCount <= 3, $"Cache exceeded cap: {cache.CachedCount}");

        await using (var conn = new NpgsqlConnection(db.DeployerConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand(
                "UPDATE public.identity_client_registrations SET disabled = true WHERE client_id = 'garage-web-local'",
                conn);
            Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
        }

        await using (var conn = new NpgsqlConnection(db.DeployerConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand(
                "UPDATE public.identity_client_registrations SET admission_held=true WHERE client_id='messages-sim-web-local'",
                conn);
            Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
        }

        var held = await cache.FindForAdmissionAsync("messages-sim-web-local", default);
        Assert.NotNull(held);
        Assert.True(held.EmergencyStop);
        Assert.False(held.Registration.Disabled);
        var admission = await cache.FindForAdmissionAsync("garage-web-local", default);
        Assert.NotNull(admission);
        Assert.True(admission.Registration.Disabled);

        await Task.Delay(TimeSpan.FromMilliseconds(1150));
        var reloaded = await cache.FindByClientIdAsync("garage-web-local", default);
        Assert.NotNull(reloaded);
        Assert.True(reloaded.Disabled);
    }

    private static async Task<HttpResponseMessage> SendAdminAsync(
        HttpClient client,
        HttpMethod method,
        string path,
        string adminKey,
        object? body = null)
    {
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Add(InternalServiceAuthenticationHandler.KeyHeaderName, adminKey);
        req.Headers.Add(InternalServiceAuthenticationHandler.ScopeHeaderName, InternalServiceAuthenticationHandler.PlatformAdminScope);
        if (body is not null)
        {
            req.Content = JsonContent.Create(body);
        }

        return await client.SendAsync(req);
    }
}
