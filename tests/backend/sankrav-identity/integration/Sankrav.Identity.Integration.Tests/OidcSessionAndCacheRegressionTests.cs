using System.Diagnostics.Metrics;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OidcSessionAndCacheRegressionTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string StubWebRedirect = "https://stub.sankrav.test/signin-callback";
    private const string Password = "synthetic oidc phrase";

    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private string SecretsPath() => Path.Combine(_tempDir, $"host-secrets-{Guid.NewGuid():N}.json");

    [Fact]
    public async Task RotatedClientSecret_IsPickedUpWithoutRestart()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var rootFactory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var factory = rootFactory.WithWebHostBuilder(b => b.UseSetting("OidcServer:ClientCacheTtlSeconds", "1"));
        _ = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "sec.rot@sankrav.test", "Sec Rot");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var stub = new StubOidcClient(browser);

        var oldSecret = (await factory.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        var pkce1 = StubOidcClient.CreatePkce();
        var (p, l) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sr1", "nr1", pkce1.Challenge)));
        var (c1, _) = await stub.SignInAndAuthorizeAsync(
            l, await p.Content.ReadAsStringAsync(), "sec.rot@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, c1, pkce1.Verifier, oldSecret))).StatusCode);

        var newSecret = "rotated-stub-web-secret-" + Guid.NewGuid().ToString("N");
        var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(secretsPath))!;
        dict["identity--code-redemption--stub-web"] = newSecret;
        await File.WriteAllTextAsync(secretsPath, JsonSerializer.Serialize(dict));
        await Task.Delay(TimeSpan.FromMilliseconds(1150));

        var pkce2 = StubOidcClient.CreatePkce();
        var (c2, _) = await stub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sr2", "nr2", pkce2.Challenge)), StubWebRedirect);
        Assert.Equal(HttpStatusCode.Unauthorized, (await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, c2, pkce2.Verifier, oldSecret))).StatusCode);

        var pkce3 = StubOidcClient.CreatePkce();
        var (c3, _) = await stub.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sr3", "nr3", pkce3.Challenge)), StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, c3, pkce3.Verifier, newSecret))).StatusCode);
    }

    [Fact]
    public async Task Reseeding_PreservesEmergencyDisable_AndDeactivatesRemovedClients()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        var dbOpts = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(db.DeployerConnectionString, n => n.MigrationsAssembly("Sankrav.Identity.Migrations"))
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
            .Options;
        await using var ctx = new IdentityDbContext(dbOpts);

        Assert.Equal(0, await Migrations.DatabaseOperations.SetClientDisabledAsync(ctx, "stub-web", true, "emergency"));
        var seeder = new ClientRegistrySeeder(ctx, TimeProvider.System);
        Assert.False((await seeder.SeedEnvironmentAsync("local", "system:test", default)).IsError);
        Assert.True((await ctx.ClientRegistrations.SingleAsync(c => c.ClientId == "stub-web")).Disabled);

        var localPath = ClientRegistrySeeder.ResolveSeedFilePath("local");
        var subsetRows = JsonSerializer.Deserialize<JsonElement[]>(await File.ReadAllTextAsync(localPath))!
            .Where(e => e.GetProperty("clientId").GetString() != "stub-native")
            .ToArray();
        var subsetFile = Path.Combine(_tempDir, "subset-local.json");
        await File.WriteAllTextAsync(subsetFile, JsonSerializer.Serialize(subsetRows));
        Assert.False((await seeder.SeedEnvironmentAsync("local", "system:test", default, subsetFile)).IsError);
        Assert.True((await ctx.ClientRegistrations.SingleAsync(c => c.ClientId == "stub-native")).Disabled);
    }

    [Fact]
    public async Task SeedDoesNotOverwriteOrDisableManagedRegistration()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(db.DeployerConnectionString, n => n.MigrationsAssembly("Sankrav.Identity.Migrations"))
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
            .Options;
        await using var ctx = new IdentityDbContext(options);
        await ctx.Database.ExecuteSqlRawAsync("""
            UPDATE identity_client_registrations
              SET management_authority='managed',active_revision=1,display_name='Reviewed managed client'
              WHERE client_id='stub-web';
            UPDATE public."OpenIddictApplications" SET "DisplayName"='Reviewed managed client'
              WHERE "ClientId"='stub-web';
            """);
        var seeder = new ClientRegistrySeeder(ctx, TimeProvider.System);
        Assert.False((await seeder.SeedEnvironmentAsync("local", "system:test", default)).IsError);
        var localPath = ClientRegistrySeeder.ResolveSeedFilePath("local");
        var rows = JsonSerializer.Deserialize<JsonElement[]>(await File.ReadAllTextAsync(localPath))!
            .Where(e => e.GetProperty("clientId").GetString() != "stub-web")
            .ToArray();
        var file = Path.Combine(_tempDir, "managed-omission.json");
        await File.WriteAllTextAsync(file, JsonSerializer.Serialize(rows));
        Assert.False((await seeder.SeedEnvironmentAsync("local", "system:test", default, file)).IsError);
        var managed = await ctx.ClientRegistrations.SingleAsync(c => c.ClientId == "stub-web");
        Assert.Equal("Reviewed managed client", managed.DisplayName);
        Assert.False(managed.Disabled);
        var appName = await ctx.Database.SqlQueryRaw<string>(
            """SELECT "DisplayName" AS "Value" FROM public."OpenIddictApplications" WHERE "ClientId"='stub-web'""")
            .SingleAsync();
        Assert.Equal(managed.DisplayName, appName);
    }

    [Fact]
    public async Task Replay_RevokesOnlyReplayedSession_AndNeverUnrevokes()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "multi.sess@sankrav.test", "Multi Session");

        var secret = (await factory.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;

        using var browserA = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        using var browserB = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var stubA = new StubOidcClient(browserA);
        var stubB = new StubOidcClient(browserB);

        var pkceA = StubOidcClient.CreatePkce();
        var (pA, lA) = await stubA.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sa1", "na1", pkceA.Challenge)));
        var (codeA, _) = await stubA.SignInAndAuthorizeAsync(
            lA, await pA.Content.ReadAsStringAsync(), "multi.sess@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stubA.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeA, pkceA.Verifier, secret))).StatusCode);

        var pkceB = StubOidcClient.CreatePkce();
        var (pB, lB) = await stubB.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sb1", "nb1", pkceB.Challenge)));
        var (codeB, _) = await stubB.SignInAndAuthorizeAsync(
            lB, await pB.Content.ReadAsStringAsync(), "multi.sess@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stubB.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeB, pkceB.Verifier, secret))).StatusCode);

        var pkceA2 = StubOidcClient.CreatePkce();
        var (codeA2, _) = await stubA.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sa2", "na2", pkceA2.Challenge)), StubWebRedirect);

        Assert.Equal(HttpStatusCode.BadRequest, (await stubA.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeA, pkceA.Verifier, secret))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await stubA.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeA2, pkceA2.Verifier, secret))).StatusCode);

        // Revoked Session A must be prompted to sign in again on GET, trailing-slash GET, and POST /connect/authorize.
        var pkceA3 = StubOidcClient.CreatePkce();
        var trailingSlashResp = await browserA.GetAsync(
            "/connect/authorize/?" + new Uri("https://accounts.sankrav.test" + StubOidcClient.BuildAuthorizeUrl(
                new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sa3s", "na3s", pkceA3.Challenge))).Query.TrimStart('?'));
        Assert.Equal(HttpStatusCode.Redirect, trailingSlashResp.StatusCode);
        Assert.StartsWith("/Account/SignIn", trailingSlashResp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        var postAuthResp = await browserA.PostAsync("/connect/authorize", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = "stub-web",
            ["redirect_uri"] = StubWebRedirect,
            ["scope"] = "openid",
            ["state"] = "sa3p",
            ["nonce"] = "na3p",
            ["code_challenge"] = pkceA3.Challenge,
            ["code_challenge_method"] = "S256",
        }));
        Assert.Equal(HttpStatusCode.Redirect, postAuthResp.StatusCode);
        Assert.StartsWith("/Account/SignIn", postAuthResp.Headers.Location?.OriginalString ?? "", StringComparison.Ordinal);

        var (pRecover, lRecover) = await stubA.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sa3", "na3", pkceA3.Challenge)));
        var (codeA3, _) = await stubA.SignInAndAuthorizeAsync(
            lRecover, await pRecover.Content.ReadAsStringAsync(), "multi.sess@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stubA.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeA3, pkceA3.Verifier, secret))).StatusCode);

        var pkceB2 = StubOidcClient.CreatePkce();
        var (codeB2, _) = await stubB.AuthorizeWithCookieAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sb2", "nb2", pkceB2.Challenge)), StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stubB.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeB2, pkceB2.Verifier, secret))).StatusCode);
    }

    [Fact]
    public async Task MaxAgeZeroAndUnmetAcr_DoNotLoop()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "loop.check@sankrav.test", "Loop Check");

        var secret = (await factory.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var stub = new StubOidcClient(browser);

        var pkceInit = StubOidcClient.CreatePkce();
        var (p0, l0) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s0", "n0", pkceInit.Challenge)));
        var (c0, _) = await stub.SignInAndAuthorizeAsync(
            l0, await p0.Content.ReadAsStringAsync(), "loop.check@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK, (await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, c0, pkceInit.Verifier, secret))).StatusCode);

        var pkceMax = StubOidcClient.CreatePkce();
        // Exercise both pipe delimiter ('|') and 3,000-character state (hashed in reauth cookie).
        var longPipeState = "abc|def|" + new string('x', 3000);
        var maxUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", StubWebRedirect, "openid", longPipeState, "nmax", pkceMax.Challenge)) + "&max_age=0";
        var (pMax, lMax) = await stub.StartInteractiveAuthorizeAsync(maxUrl);
        var (codeMax, returnedState) = await stub.SignInAndAuthorizeAsync(
            lMax, await pMax.Content.ReadAsStringAsync(), "loop.check@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(longPipeState, returnedState);
        Assert.Equal(HttpStatusCode.OK, (await stub.RedeemCodeAsync(
            new RedeemParams("stub-web", StubWebRedirect, codeMax, pkceMax.Verifier, secret))).StatusCode);

        var pkceAcr = StubOidcClient.CreatePkce();
        var acrUrl = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", StubWebRedirect, "openid", "acr|with|pipes", "nacr", pkceAcr.Challenge)) + "&acr_values=mfa";
        var (pAcr, lAcr) = await stub.StartInteractiveAuthorizeAsync(acrUrl);
        var postResp = await browser.PostAsync(lAcr, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(await pAcr.Content.ReadAsStringAsync()),
            ["returnUrl"] = System.Web.HttpUtility.ParseQueryString(new Uri("https://accounts.sankrav.test" + lAcr).Query)["returnUrl"]!,
            ["identifier"] = "loop.check@sankrav.test",
            ["password"] = Password,
        }));
        Assert.Equal(HttpStatusCode.Redirect, postResp.StatusCode);
        var resumeResp = await browser.GetAsync(postResp.Headers.Location!);
        Assert.Equal(HttpStatusCode.Redirect, resumeResp.StatusCode);
        Assert.Contains("error=unmet_authentication_requirements", resumeResp.Headers.Location!.AbsoluteUri, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UnknownClientIds_DoNotQueryOrEvictCache_AndKeepMetricCardinalityBounded()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var pkce = StubOidcClient.CreatePkce();

        // Warm snapshot cache once.
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sw", "nw", pkce.Challenge)))).StatusCode);

        var seenClientTags = new HashSet<string>(StringComparer.Ordinal);
        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (inst, listener) =>
        {
            if (inst.Meter.Name == IdentityTelemetry.Meter.Name)
            {
                listener.EnableMeasurementEvents(inst);
            }
        };
        meterListener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var t in tags)
            {
                if (t.Key == "client_id" && t.Value is string v)
                {
                    seenClientTags.Add(v);
                }
            }
        });
        meterListener.Start();

        using var monitor = new CommandMonitor();
        _ = monitor.Take();
        for (var i = 0; i < 300; i++)
        {
            var junkResp = await browser.GetAsync(StubOidcClient.BuildAuthorizeUrl(
                new AuthorizeParams($"junk-client-{i}", StubWebRedirect, "openid", "sj", "nj", pkce.Challenge)));
            Assert.Equal(HttpStatusCode.Unauthorized, junkResp.StatusCode);
        }

        Assert.Equal(0, monitor.Take());
        Assert.DoesNotContain(seenClientTags, tag => tag.StartsWith("junk-client-", StringComparison.Ordinal));
        Assert.Contains("unknown", seenClientTags);
        Assert.NotNull(await factory.Services.GetRequiredService<ClientRegistryCache>().FindByClientIdAsync("stub-web", default));
    }

    [Fact]
    public async Task CrossClientAndTrailingSlashTokenReplay_RevokeOriginalSessionBindingAndAudit()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        var userA = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "cross.replay@sankrav.test", "Cross Replay");
        var userB = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "slash.replay@sankrav.test", "Slash Replay");
        var secret = (await factory.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;

        // 1) Cross-client replay: redeem stub-web code, then replay it as stub-native -> revokes stub-web binding!
        using var browserA = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var stubA = new StubOidcClient(browserA);
        var pkceA = StubOidcClient.CreatePkce();
        var (pA, lA) = await stubA.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "sc", "nc", pkceA.Challenge)));
        var (codeA, _) = await stubA.SignInAndAuthorizeAsync(
            lA, await pA.Content.ReadAsStringAsync(), "cross.replay@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK,
            (await stubA.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, codeA, pkceA.Verifier, secret))).StatusCode);

        var crossReplay = await stubA.RedeemCodeAsync(
            new RedeemParams("stub-native", "com.sankrav.stub://callback", codeA, pkceA.Verifier));
        Assert.Equal(HttpStatusCode.BadRequest, crossReplay.StatusCode);
        Assert.Equal(1, await CountRevokedBindingsAsync(db.HostRuntimeConnectionString, userA, "stub-web"));
        var crossAudit = await GetLatestReplayAuditAsync(db.HostRuntimeConnectionString, userA);
        Assert.NotNull(crossAudit);
        Assert.StartsWith("replay:stub-web:", crossAudit, StringComparison.Ordinal);
        Assert.EndsWith(":by=stub-native", crossAudit, StringComparison.Ordinal);

        // 2) Trailing-slash /connect/token/ replay: revokes stub-web binding AND records audit row!
        using var browserB = OidcProtocolIntegrationTests.CreateBrowserClient(factory);
        var stubB = new StubOidcClient(browserB);
        var pkceB = StubOidcClient.CreatePkce();
        var (pB, lB) = await stubB.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "ss", "ns", pkceB.Challenge)));
        var (codeB, _) = await stubB.SignInAndAuthorizeAsync(
            lB, await pB.Content.ReadAsStringAsync(), "slash.replay@sankrav.test", Password, StubWebRedirect);
        Assert.Equal(HttpStatusCode.OK,
            (await stubB.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, codeB, pkceB.Verifier, secret))).StatusCode);

        using var slashReq = new HttpRequestMessage(HttpMethod.Post, "/connect/token/")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = "stub-web",
                ["client_secret"] = secret,
                ["redirect_uri"] = StubWebRedirect,
                ["code"] = codeB,
                ["code_verifier"] = pkceB.Verifier,
            }),
        };
        using var slashResp = await browserB.SendAsync(slashReq);
        Assert.Equal(HttpStatusCode.BadRequest, slashResp.StatusCode);
        Assert.Equal(1, await CountRevokedBindingsAsync(db.HostRuntimeConnectionString, userB, "stub-web"));
        var sameClientAudit = await GetLatestReplayAuditAsync(db.HostRuntimeConnectionString, userB);
        Assert.NotNull(sameClientAudit);
        Assert.StartsWith("replay:stub-web:", sameClientAudit, StringComparison.Ordinal);
        Assert.DoesNotContain(":by=", sameClientAudit, StringComparison.Ordinal);
    }

    private static async Task<int> CountRevokedBindingsAsync(string cs, Guid subject, string clientId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            """
            SELECT count(*)::int FROM public.identity_session_client_bindings
            WHERE subject = @sub AND client_id = @cid AND revoked_at_utc IS NOT NULL
            """,
            conn);
        cmd.Parameters.AddWithValue("sub", subject);
        cmd.Parameters.AddWithValue("cid", clientId);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task<string?> GetLatestReplayAuditAsync(string cs, Guid subject)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            """
            SELECT outcome FROM public.account_audit
            WHERE actor = @sub AND method = 'oidc_token'
            ORDER BY recorded DESC LIMIT 1
            """,
            conn);
        cmd.Parameters.AddWithValue("sub", subject);
        return (string?)await cmd.ExecuteScalarAsync();
    }
}
