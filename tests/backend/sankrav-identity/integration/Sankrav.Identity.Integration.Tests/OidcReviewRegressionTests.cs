using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Controllers;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OidcReviewRegressionTests(SharedPostgresFixture fixture) : IDisposable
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
    public async Task CspFormAction_AllowsRegisteredCallbackOriginOnly_AndHostRoleCannotEditRedirectUris()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(factory);

        var pkce = StubOidcClient.CreatePkce();
        var stub = new StubOidcClient(browser);
        var (signInResp, _) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "st-csp", "nc-csp", pkce.Challenge)));
        var csp = signInResp.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("form-action 'self' https://stub.sankrav.test", csp, StringComparison.Ordinal);

        var evilUrl = "/Account/SignIn?returnUrl=" + Uri.EscapeDataString(
            "/connect/authorize?client_id=stub-web&redirect_uri=https://evil.example/cb");
        var evilResp = await browser.GetAsync(evilUrl);
        var evilCsp = evilResp.Headers.GetValues("Content-Security-Policy").Single();
        Assert.DoesNotContain("evil.example", evilCsp, StringComparison.Ordinal);
        Assert.Contains("form-action 'self';", evilCsp, StringComparison.Ordinal);

        await using var hostConn = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await hostConn.OpenAsync();
        var denied = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var cmd = new NpgsqlCommand(
                "UPDATE public.identity_client_registrations SET redirect_uris = ARRAY['https://evil.example/cb'] WHERE client_id = 'stub-web'",
                hostConn);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", denied.SqlState);
    }

    [Fact]
    public async Task TwoReplicas_ReceivePgNotifyForKeyDenialAndClientDisable()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-02");

        await using var r1Root = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        await using var r2Root = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var r1 = r1Root.WithWebHostBuilder(b => b.UseSetting("OidcServer:ClientCacheTtlSeconds", "300"));
        using var r2 = r2Root.WithWebHostBuilder(b => b.UseSetting("OidcServer:ClientCacheTtlSeconds", "300"));
        using var c1 = OidcProtocolIntegrationTests.CreateBrowserClient(r1);
        using var c2 = OidcProtocolIntegrationTests.CreateBrowserClient(r2);

        Assert.Contains("kid-local-2026-01", await c2.GetStringAsync("/.well-known/jwks"), StringComparison.Ordinal);
        var pkce = StubOidcClient.CreatePkce();
        Assert.Equal(HttpStatusCode.Redirect, (await c2.GetAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s1", "n1", pkce.Challenge)))).StatusCode);

        var adminKey = (await r1.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.PlatformAdmin, "host", default)).Value;

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            c1, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-02/register-next", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            c1, HttpMethod.Post, "/internal/platform/keys/kid-local-2026-01/deny", adminKey,
            new DenyKeyRequest("kid-local-2026-02"))).StatusCode);

        Assert.True(await WaitUntilAsync(async () =>
        {
            var jwks = await c2.GetStringAsync("/.well-known/jwks");
            return !jwks.Contains("kid-local-2026-01", StringComparison.Ordinal)
                && jwks.Contains("kid-local-2026-02", StringComparison.Ordinal);
        }), "Replica 2 did not receive pg_notify for signing key denial.");

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            c1, HttpMethod.Put, "/internal/platform/clients/stub-web/disabled", adminKey,
            new UpdateClientDisabledRequest(true, "two-replica drill"))).StatusCode);

        Assert.True(await WaitUntilAsync(async () =>
        {
            var resp = await c2.GetAsync(StubOidcClient.BuildAuthorizeUrl(
                new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s2", "n2", pkce.Challenge)));
            return resp.StatusCode == HttpStatusCode.ServiceUnavailable;
        }), "Replica 2 did not receive pg_notify for client disable.");
    }

    [Fact]
    public async Task DeniedKey_NeverReturnsWhenKeyRegistryDatabaseIsUnreachable()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = factory.CreateClient();

        var secretStore = factory.Services.GetRequiredService<ISecretStore>();
        var secOpts = factory.Services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>();
        var oidcOpts = factory.Services.GetRequiredService<IOptions<OidcServerOptions>>();
        var brokenManager = new SigningKeyManager(
            () => throw new InvalidOperationException("simulated DB outage"),
            new SecretStoreKeyMaterialProvider(secretStore),
            secOpts,
            oidcOpts,
            TimeProvider.System);

        var loadedOnOutage = await brokenManager.LoadPublishedMaterialAsync(default);
        Assert.NotNull(loadedOnOutage.Failure);
        Assert.Equal(Domain.Common.Errors.Errors.Oidc.KeyRegistryUnavailableCode, loadedOnOutage.Failure.Value.Code);
    }

    [Fact]
    public async Task DeployedKeyCli_BootstrapsRotatesAndGuardsDenyReplacement()
    {
        var secretsPath = SecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false, hostSecretsPath: secretsPath);
        await ProvisionExtraKeysAsync(secretsPath, "kid-local-2026-02", "kid-local-2026-03");

        var priorConn = Environment.GetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION");
        var priorKey = Environment.GetEnvironmentVariable("SecretStore__ActiveSigningKeyId");
        var priorEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        var priorOverlap = Environment.GetEnvironmentVariable("OidcServer__KeyOverlapHours");
        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", db.DeployerConnectionString);
        try
        {
            // Outside Local/Dev/Testing, deploy must fail closed if SecretStore__ActiveSigningKeyId is missing.
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
            Environment.SetEnvironmentVariable("SecretStore__ActiveSigningKeyId", null);
            Assert.Equal(2, await Migrations.Program.Main(["deploy"]));

            Environment.SetEnvironmentVariable("SecretStore__ActiveSigningKeyId", "kid-local-2026-01");
            Assert.Equal(0, await Migrations.Program.Main(["deploy"]));
            Assert.Equal(2, await Migrations.Program.Main(["seed-clients", "--env", "local"]));
            Assert.Equal(0, await Migrations.Program.Main(["list-keys"]));
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-local-2026-02"]));
            Assert.Equal(1, await Migrations.Program.Main(["promote-key", "kid-local-2026-02"]));
            Environment.SetEnvironmentVariable("OidcServer__KeyOverlapHours", "0");
            Assert.Equal(1, await Migrations.Program.Main(["promote-key", "kid-local-2026-02"]));
            Assert.Equal(0, await Migrations.Program.Main(["promote-key", "kid-local-2026-02", "--force"]));
            Environment.SetEnvironmentVariable("OidcServer__KeyOverlapHours", "24");
            Assert.Equal(1, await Migrations.Program.Main(["retire-key", "kid-local-2026-01"]));
            Assert.Equal(0, await Migrations.Program.Main(["retire-key", "kid-local-2026-01", "--force"]));
            Assert.Equal(1, await Migrations.Program.Main(
                ["deny-key", "kid-local-2026-02", "--replacement", "missing-key"]));
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-local-2026-03"]));
            Assert.Equal(1, await Migrations.Program.Main(
                ["deny-key", "kid-local-2026-02", "--replacement", "kid-local-2026-03"]));
            Assert.Equal(0, await Migrations.Program.Main(
                ["deny-key", "kid-local-2026-02", "--replacement", "kid-local-2026-03", "--force"]));
            // Mistyped/unreadable Next key must NOT take down replicas.
            Assert.Equal(0, await Migrations.Program.Main(["register-next-key", "kid-typo-unreadable"]));
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", priorConn);
            Environment.SetEnvironmentVariable("SecretStore__ActiveSigningKeyId", priorKey);
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", priorEnv);
            Environment.SetEnvironmentVariable("OidcServer__KeyOverlapHours", priorOverlap);
        }

        await AssertSigningKeyAuditTrailAsync(db.HostRuntimeConnectionString);
        await AddSyntheticClientsAsync(db.DeployerConnectionString);

        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            factory, db.HostRuntimeConnectionString, "cli.rot@sankrav.test", "CLI Rot User");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(factory);

        // Even with kid-typo-unreadable registered as Next, JWKS stays 200 with kid-local-2026-03 active.
        var jwksResp = await browser.GetAsync("/.well-known/jwks");
        Assert.Equal(HttpStatusCode.OK, jwksResp.StatusCode);
        var jwksBody = await jwksResp.Content.ReadAsStringAsync();
        Assert.Contains("kid-local-2026-03", jwksBody, StringComparison.Ordinal);
        Assert.DoesNotContain("kid-typo-unreadable", jwksBody, StringComparison.Ordinal);

        var stub = new StubOidcClient(browser);
        var secret = (await factory.Services.GetRequiredService<IServiceCredentialProvider>()
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web", default)).Value;
        var pkce = StubOidcClient.CreatePkce();
        var (p, l) = await stub.StartInteractiveAuthorizeAsync(StubOidcClient.BuildAuthorizeUrl(
            new AuthorizeParams("stub-web", StubWebRedirect, "openid", "s-cli", "n-cli", pkce.Challenge)));
        var (code, _) = await stub.SignInAndAuthorizeAsync(
            l, await p.Content.ReadAsStringAsync(), "cli.rot@sankrav.test", Password, StubWebRedirect);
        var tok = await stub.RedeemCodeAsync(new RedeemParams("stub-web", StubWebRedirect, code, pkce.Verifier, secret));
        Assert.Equal(HttpStatusCode.OK, tok.StatusCode);
        Assert.Equal("kid-local-2026-03", new JsonWebTokenHandler().ReadJsonWebToken(tok.IdToken!).Kid);
    }

    private static async Task AddSyntheticClientsAsync(string connectionString)
    {
        var options = new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(connectionString).Options;
        await using var context = new IdentityDbContext(options);
        Assert.False(await context.ClientRegistrations.AnyAsync());
        var seeder = new ClientRegistrySeeder(context, TimeProvider.System);
        var result = await seeder.SeedEnvironmentAsync("local", "system:test", CancellationToken.None);
        Assert.False(result.IsError);
    }

    private static async Task AssertSigningKeyAuditTrailAsync(string hostCs)
    {
        await using var auditConn = new NpgsqlConnection(hostCs);
        await auditConn.OpenAsync();
        await using var cmd = new NpgsqlCommand(
            "SELECT outcome FROM public.account_audit WHERE method = 'signing_key'",
            auditConn);
        var outcomes = new List<string>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            outcomes.Add(reader.GetString(0));
        }

        Assert.Contains(outcomes, o => o.StartsWith("register_next:kid-local-2026-02:job:", StringComparison.Ordinal));
        Assert.Contains(outcomes, o => o.StartsWith("retire_force:kid-local-2026-01:job:", StringComparison.Ordinal));
        Assert.Contains(outcomes, o => o.StartsWith("deny:kid-local-2026-02:job:", StringComparison.Ordinal));
        Assert.Contains(outcomes, o => o.StartsWith("promote_replacement_force:kid-local-2026-03:job:", StringComparison.Ordinal));
    }

    private static async Task ProvisionExtraKeysAsync(string secretsPath, params string[] keyIds)
    {
        Dictionary<string, string> dict = File.Exists(secretsPath)
            ? JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(secretsPath))!
            : [with(StringComparer.Ordinal)];
        foreach (var id in keyIds)
        {
            dict[$"{SecretStoreKeyMaterialProvider.SigningKeyPrefix}{id}"] = SecretStoreKeyMaterialProvider.GenerateRsaPem();
        }

        await File.WriteAllTextAsync(secretsPath, JsonSerializer.Serialize(dict));
    }

    private static async Task<bool> WaitUntilAsync(Func<Task<bool>> predicate)
    {
        for (var i = 0; i < 40; i++)
        {
            if (await predicate())
            {
                return true;
            }

            await Task.Delay(100);
        }

        return false;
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
