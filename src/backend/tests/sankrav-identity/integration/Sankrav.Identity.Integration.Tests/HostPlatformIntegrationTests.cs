using Sankrav.Identity.Infrastructure.Middleware;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Net.Http.Headers;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Controllers;
using Sankrav.Identity.Host.Middleware;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Serialization;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Integration.Tests;

internal sealed class IdentityHostFactory(
    string connectionString,
    string hostSecretsPath,
    string expectedMigrationId,
    QueryCountInterceptor queryCounter,
    string signingKeyId = "kid-local-2026-01",
    bool exposeInternal = true,
    bool enableRegistryNotifications = true) : WebApplicationFactory<Sankrav.Identity.Host.Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:IdentityDb", connectionString);
        builder.UseSetting("OidcServer:EnableRegistryNotifications", enableRegistryNotifications ? "true" : "false");
        builder.UseSetting("IdentityPlatform:IssuerUri", "https://accounts.sankrav.test");
        builder.UseSetting("IdentityPlatform:ComponentName", "host");
        builder.UseSetting("IdentityPlatform:ExpectedMigrationId", expectedMigrationId);
        builder.UseSetting("IdentityPlatform:ReadinessCacheSeconds", "5");
        builder.UseSetting("IdentityPlatform:RequireKeyRing", "true");
        builder.UseSetting("IdentityPlatform:RequireSigningKeys", "true");
        builder.UseSetting("IdentityPlatform:ExposeInternalEndpoints", exposeInternal ? "true" : "false");
        builder.UseSetting("IdentityPlatform:DatabaseSslMode", "Prefer");
        builder.UseSetting("SecretStore:Provider", "LocalFile");
        builder.UseSetting("SecretStore:LocalStorePath", hostSecretsPath);
        builder.UseSetting("SecretStore:ActiveSigningKeyId", signingKeyId);
        builder.UseSetting("SecretStore:ActiveEncryptionKeyId", "enc-local-2026-01");
        builder.UseSetting("SecretStore:ActiveDataProtectionKeyId", "dp-local-2026-01");
        builder.UseSetting("Delivery:EnableTestSinkApi", "true");
        builder.UseSetting("Delivery:ForwardToExternalSinks", "false");
        builder.UseSetting("Delivery:RestrictRecipientsToAllowList", "true");
        builder.UseSetting("Delivery:AllowedEmailDomains:0", "sankrav.test");
        builder.UseSetting("Delivery:AllowedSmsPrefixes:0", "+1555");
        builder.UseSetting("AllowedHosts", "accounts.sankrav.test;localhost");

        // Real EF Core DbCommandInterceptor counts actual executed SQL commands (including readiness).
        builder.ConfigureServices(services =>
        {
            services.AddSingleton<DbCommandInterceptor>(queryCounter);
        });
    }
}

[Collection(PostgresIntegrationGroup.Name)]
public sealed class HostPlatformIntegrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        $"sankrav-id-host-int-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private string HostSecretsPath() => Path.Combine(_tempDir, "host-secrets.json");

    private static async Task VerifyRingBudgetAsync(IdentityHostFactory factory, QueryCountInterceptor counter)
    {
        Assert.True(factory.Services.GetRequiredService<IKeyRingHealthProbe>().IsHealthy);
        Assert.True(factory.Services.GetRequiredService<IKeyMaterialHealthProbe>().IsHealthy);

        counter.Reset();
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var context = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
            Assert.Equal(QueryTrackingBehavior.NoTracking, context.ChangeTracker.QueryTrackingBehavior);
            await Host.Services.KeyRingWarmupHostedService.VerifyPersistedKeysAsync(context, scope.ServiceProvider, CancellationToken.None);
            Assert.Equal(QueryBudgets.KeyRingRefresh, counter.Count);
        }
    }

    [Fact]
    public async Task FrontAddress_OpensAccountPages()
    {
        var secretsPath = HostSecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var client = factory.CreateClient(new() { BaseAddress = new("https://accounts.sankrav.test") });

        using var response = await client.GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("/Account/SignIn", response.RequestMessage?.RequestUri?.AbsolutePath);
    }

    [Fact]
    public async Task HostEndpoints_EnforceRealQueryBudgetsPinnedIssuerNoDuplicateDiscoveryAndHeaders()
    {
        var secretsPath = HostSecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var counter = new QueryCountInterceptor();

        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            counter);
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://accounts.sankrav.test"),
        });

        foreach (var method in new[] { HttpMethod.Get, HttpMethod.Options })
        {
            using var request = new HttpRequestMessage(method, "/.well-known/openid-configuration");
            request.Headers.Add("Origin", "https://outside.example");
            request.Headers.Add("Access-Control-Request-Method", "GET");
            using var response = await client.SendAsync(request);
            Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        }

        // 1. Liveness: 0 DB round trips + security headers + HSTS on HTTPS.
        counter.Reset();
        var liveResponse = await client.GetAsync("/health/live");
        Assert.Equal(HttpStatusCode.OK, liveResponse.StatusCode);
        QueryBudgets.AssertWithinBudget("Liveness", counter.Count, QueryBudgets.Liveness);
        Assert.Equal(SecurityHeadersMiddleware.FrameOptionsValue,
            liveResponse.Headers.GetValues(HeaderNames.XFrameOptions).Single());
        Assert.Equal(SecurityHeadersMiddleware.StrictTransportSecurityValue,
            liveResponse.Headers.GetValues(HeaderNames.StrictTransportSecurity).Single());
        Assert.Contains("no-store", liveResponse.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.Ordinal);

        // 2. Discovery: untrusted Host rejected (400); allowed localhost still returns pinned issuer (0 DB round trips).
        using var spoofedRequest = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        spoofedRequest.Headers.Host = "spoofed.evil.example";
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(spoofedRequest)).StatusCode);

        counter.Reset();
        using var discoveryRequest = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        discoveryRequest.Headers.Host = "localhost";
        var discoveryResponse = await client.SendAsync(discoveryRequest);
        Assert.Equal(HttpStatusCode.OK, discoveryResponse.StatusCode);
        QueryBudgets.AssertWithinBudget("Discovery", counter.Count, QueryBudgets.Discovery);
        using var discoveryJson = JsonDocument.Parse(await discoveryResponse.Content.ReadAsStringAsync());
        Assert.Equal("https://accounts.sankrav.test", discoveryJson.RootElement.GetProperty("issuer").GetString());
        Assert.Equal("https://accounts.sankrav.test/.well-known/jwks",
            discoveryJson.RootElement.GetProperty("jwks_uri").GetString());

        var deadDiscovery = await client.GetAsync("/.well-known/openiddict-internal-disabled");
        Assert.Equal(HttpStatusCode.NotFound, deadDiscovery.StatusCode);

        await VerifyRingBudgetAsync(factory, counter);

        // 3. Readiness: REAL EF interceptor counts 1 SQL command uncached, 0 cached; minimal public payload.
        counter.Reset();
        var calls = Enumerable.Range(0, 16).Select(_ => client.GetAsync("/health/ready"));
        var responses = await Task.WhenAll(calls);
        Assert.All(responses, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        var readyFirst = responses[0];
        Assert.Equal(HttpStatusCode.OK, readyFirst.StatusCode);
        QueryBudgets.AssertWithinBudget("ReadinessUncached", counter.Count, QueryBudgets.ReadinessUncached);
        Assert.Equal(1, counter.Count);
        var readyBody = await readyFirst.Content.ReadAsStringAsync();
        Assert.DoesNotContain(db.LatestMigrationId, readyBody, StringComparison.Ordinal);

        counter.Reset();
        var readySecond = await client.GetAsync("/health/ready");
        Assert.Equal(HttpStatusCode.OK, readySecond.StatusCode);
        QueryBudgets.AssertWithinBudget("ReadinessCached", counter.Count, QueryBudgets.ReadinessCached);
        Assert.Equal(0, counter.Count);

        // Deliberate over-budget assertion fails visibly (PM1 / PM12).
        Assert.Throws<QueryBudgetExceededException>(() =>
            QueryBudgets.AssertWithinBudget("OverBudgetProbe", actualCount: 3, maxBudget: 1));
    }

    [Fact]
    public async Task Readiness_PassesAfterForwardCompatibleNPlus1Migration_AndFailsOnMissingMigrationOrKey()
    {
        var secretsPath = HostSecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);

        // Apply a forward-compatible N+1 migration entry while Host still expects Baseline (deploy/rollback posture).
        await using (var conn = new NpgsqlConnection(db.DeployerConnectionString))
        {
            await conn.OpenAsync();
            const string insertNPlus1Sql =
                "INSERT INTO public.\"__EFMigrationsHistory\" (\"MigrationId\", \"ProductVersion\") " +
                "VALUES ('20261219999999_ForwardNPlus1', '11.0.1')";
            await using var cmd = new NpgsqlCommand(insertNPlus1Sql, conn);
            await cmd.ExecuteNonQueryAsync();
        }

        await using (var releaseNFactory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor()))
        {
            using var client = releaseNFactory.CreateClient();
            var ready = await client.GetAsync("/health/ready");
            Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        }

        // Unapplied expected migration returns 503 SchemaVersionMismatch.
        await using (var futureFactory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, "20991231235959_FutureMigration", new QueryCountInterceptor()))
        {
            using var client = futureFactory.CreateClient();
            var response = await client.GetAsync("/health/ready");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
            var problem = await response.Content.ReadFromJsonAsync(IdentityJsonContext.Default.PublicError);
            Assert.Equal(Errors.Platform.SchemaVersionMismatchCode, problem?.Code);
        }

        // Missing signing key returns 503 SigningKeyUnavailable (Finding 5).
        await using (var badKeyFactory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor(), signingKeyId: "kid-missing"))
        {
            using var client = badKeyFactory.CreateClient();
            var response = await client.GetAsync("/health/ready");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
            var problem = await response.Content.ReadFromJsonAsync(IdentityJsonContext.Default.PublicError);
            Assert.Equal(Errors.Platform.SigningKeyUnavailableCode, problem?.Code);
        }
    }

    [Fact]
    public async Task MissingKey_RecoversReadinessAndServesJwksAfterRepair()
    {
        var secretsPath = Path.Combine(_tempDir, "recover.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: secretsPath);
        var original = await File.ReadAllTextAsync(secretsPath);
        var entries = JsonSerializer.Deserialize<Dictionary<string, string>>(original)!;
        Assert.True(entries.Remove("identity--signing-key--kid-local-2026-01"));
        await File.WriteAllTextAsync(secretsPath, JsonSerializer.Serialize(entries));
        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var client = factory.CreateClient();
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("/health/ready")).StatusCode);
        await File.WriteAllTextAsync(secretsPath, original);
        for (var attempt = 0; attempt < 30; attempt++)
        {
            if ((await client.GetAsync("/health/ready")).IsSuccessStatusCode)
            {
                break;
            }

            await Task.Delay(500);
        }

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/ready")).StatusCode);
        var jwks = await client.GetStringAsync("/.well-known/jwks");
        Assert.Contains("kid-local-2026-01", jwks, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InternalRoutes_RequireServiceAuth_DeriveActor_AndPreventOpenMailRelay()
    {
        var secretsPath = HostSecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        var counter = new QueryCountInterceptor();

        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, counter);
        using var client = factory.CreateClient();

        await AssertUnauthenticatedInternalRoutesRejectedAsync(client);

        var credProvider = factory.Services.GetRequiredService<IServiceCredentialProvider>();
        var adminKey = (await credProvider.GetCredentialAsync(
            ServiceCredentialPurpose.PlatformAdmin, "host", CancellationToken.None)).Value;
        var sinkKey = (await credProvider.GetCredentialAsync(
            ServiceCredentialPurpose.TestSink, "host", CancellationToken.None)).Value;

        // Authenticated test sink rejects disallowed external domain (no open mail relay).
        var relayResp = await SendInternalAsync(
            client, HttpMethod.Post, "/internal/test-sink/email", sinkKey,
            InternalServiceAuthenticationHandler.TestSinkScope,
            new SendEmailRequest("victim@external.example", "Phish", "Body"));
        Assert.Equal(HttpStatusCode.BadRequest, relayResp.StatusCode);

        // Authenticated allowed email & SMS enqueue within 1 DB round trip.
        counter.Reset();
        var emailResp = await SendInternalAsync(
            client, HttpMethod.Post, "/internal/test-sink/email", sinkKey,
            InternalServiceAuthenticationHandler.TestSinkScope,
            new SendEmailRequest("alice@sankrav.test", "Verify", "Code 112233"));
        Assert.Equal(HttpStatusCode.Accepted, emailResp.StatusCode);
        QueryBudgets.AssertWithinBudget("DeliverySinkSendEmail", counter.Count, QueryBudgets.DeliverySinkSend);

        var smsResp = await SendInternalAsync(
            client, HttpMethod.Post, "/internal/test-sink/sms", sinkKey,
            InternalServiceAuthenticationHandler.TestSinkScope,
            new SendSmsRequest("+15550100003", "OTP 445566"));
        Assert.Equal(HttpStatusCode.Accepted, smsResp.StatusCode);

        counter.Reset();
        var listResp = await SendInternalAsync(
            client, HttpMethod.Get, "/internal/test-sink/messages", sinkKey,
            InternalServiceAuthenticationHandler.TestSinkScope);
        Assert.Equal(HttpStatusCode.OK, listResp.StatusCode);
        var messages = await listResp.Content.ReadFromJsonAsync(
            IdentityJsonContext.Default.IReadOnlyListDeliveryMessagePayload);
        Assert.Equal(2, messages?.Count);
        QueryBudgets.AssertWithinBudget("DeliverySinkList", counter.Count, QueryBudgets.DeliverySinkList);

        counter.Reset();
        var switches = await SendInternalAsync(
            client, HttpMethod.Get, "/internal/platform/switches", adminKey,
            InternalServiceAuthenticationHandler.PlatformAdminScope, null);
        Assert.Equal(HttpStatusCode.OK, switches.StatusCode);
        Assert.Equal(QueryBudgets.FeatureSwitchList, counter.Count);

        // Authenticated switch update derives actor from principal and disables SMS.
        counter.Reset();
        var toggleResp = await SendInternalAsync(
            client, HttpMethod.Put, "/internal/platform/switches/sms_delivery", adminKey,
            InternalServiceAuthenticationHandler.PlatformAdminScope,
            new UpdateFeatureSwitchRequest(false, "Spend cap test"));
        Assert.Equal(HttpStatusCode.OK, toggleResp.StatusCode);
        var updatedSwitch = await toggleResp.Content.ReadFromJsonAsync(IdentityJsonContext.Default.FeatureSwitchDto);
        Assert.Equal("service:platform-admin", updatedSwitch?.UpdatedBy);
        QueryBudgets.AssertWithinBudget("FeatureSwitchUpdate", counter.Count, QueryBudgets.FeatureSwitchUpdate);

        var blockedSms = await SendInternalAsync(
            client, HttpMethod.Post, "/internal/test-sink/sms", sinkKey,
            InternalServiceAuthenticationHandler.TestSinkScope,
            new SendSmsRequest("+15550100003", "OTP 999999"));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, blockedSms.StatusCode);
    }

    private static async Task<HttpResponseMessage> SendInternalAsync(
        HttpClient client,
        HttpMethod method,
        string url,
        string key,
        string scope,
        object? body = null)
    {
        using var req = CreateInternalRequest(method, url, key, scope, body);
        return await client.SendAsync(req);
    }

    private static async Task AssertUnauthenticatedInternalRoutesRejectedAsync(HttpClient client)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/internal/platform/switches")).StatusCode);
        var putResp = await client.PutAsJsonAsync(
            "/internal/platform/switches/closure_processing",
            new UpdateFeatureSwitchRequest(true, "attack"));
        Assert.Equal(HttpStatusCode.Unauthorized, putResp.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/internal/test-sink/messages")).StatusCode);
    }

    [Fact]
    public async Task DataProtectionKeyRing_PersistsVersionedEncryptedAcrossRestartAndTwoInstances()
    {
        var secretsPath = HostSecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);

        string protectedCookiePayload;
        await using (var instanceA = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor()))
        {
            _ = instanceA.CreateClient();
            var protectorA = instanceA.Services
                .GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("Sankrav.Identity.Cookie.Test");
            protectedCookiePayload = protectorA.Protect("session=abc123;sub=user-1");
        }

        await using (var conn = new NpgsqlConnection(db.HostRuntimeConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand("SELECT \"Xml\" FROM public.\"DataProtectionKeys\"", conn);
            var xml = Convert.ToString(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
            Assert.NotNull(xml);
            Assert.Contains("encryptedSecret", xml, StringComparison.Ordinal);
            Assert.Contains("keyId=\"dp-local-2026-01\"", xml, StringComparison.Ordinal);
            Assert.DoesNotContain("masterKey", xml, StringComparison.Ordinal);
        }

        await using var instanceB = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        _ = instanceB.CreateClient();
        var protectorB = instanceB.Services
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("Sankrav.Identity.Cookie.Test");

        Assert.Equal("session=abc123;sub=user-1", protectorB.Unprotect(protectedCookiePayload));

        // Corrupting the historical DP master key MUST fail readiness (503 KeyRingUnavailable)
        // instead of silently minting a new key and invalidating all sessions.
        var json = await File.ReadAllTextAsync(secretsPath);
        var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(json)!;
        dict["identity--dp-master-key--dp-local-2026-01"] = Convert.ToBase64String(new byte[32]);
        await File.WriteAllTextAsync(secretsPath, JsonSerializer.Serialize(dict));

        await using var wrongMasterKeyFactory = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var wrongKeyClient = wrongMasterKeyFactory.CreateClient();
        var wrongKeyResp = await wrongKeyClient.GetAsync("/health/ready");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, wrongKeyResp.StatusCode);
        var err = await wrongKeyResp.Content.ReadFromJsonAsync(IdentityJsonContext.Default.PublicError);
        Assert.Equal(Errors.Platform.KeyRingUnavailableCode, err?.Code);
    }

    [Fact]
    public async Task HostFilteringAndHiddenInternalEndpoints_RejectUntrustedHostAndHideInternalRoutes()
    {
        var secretsPath = HostSecretsPath();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);

        await using var factory = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            new QueryCountInterceptor(),
            exposeInternal: false);
        using var client = factory.CreateClient();

        using var badHostReq = new HttpRequestMessage(HttpMethod.Get, "/health/live");
        badHostReq.Headers.Host = "evil.example";
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(badHostReq)).StatusCode);

        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/internal/platform/switches")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/internal/test-sink/messages")).StatusCode);
    }

    [Fact]
    public async Task SeedCommand_IsIdempotentWithinQueryBudget_AndNoPrivateMaterialInDatabase()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        var counter = new QueryCountInterceptor();

        var dbOptions = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(db.DeployerConnectionString, npgsql => npgsql.MigrationsAssembly("Sankrav.Identity.Migrations"))
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
            .AddInterceptors(counter)
            .Options;

        await using var context = new IdentityDbContext(dbOptions);
        var seeder = new PlatformSeeder(context, TimeProvider.System);

        counter.Reset();
        await seeder.SeedFixturesAsync("kid-local-2026-01", CancellationToken.None);
        QueryBudgets.AssertWithinBudget("SeedFixturesBatch", counter.Count, QueryBudgets.SeedBatchTotal);

        Assert.Equal(8, await context.FeatureSwitches.CountAsync());
        Assert.False(await context.FeatureSwitches.AnyAsync(item => item.Name == "recovery_activation" && item.Enabled));
        Assert.Equal(1, await context.KeyReferences.CountAsync());
        Assert.Equal(3, await context.Users.CountAsync());

        var keyIds = await context.KeyReferences.Select(k => k.KeyId).ToListAsync();
        Assert.All(keyIds, id => Assert.DoesNotContain("PRIVATE KEY", id, StringComparison.OrdinalIgnoreCase));
    }

    private static HttpRequestMessage CreateInternalRequest(
        HttpMethod method,
        string path,
        string key,
        string scope,
        object? body = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add(InternalServiceAuthenticationHandler.KeyHeaderName, key);
        req.Headers.Add(InternalServiceAuthenticationHandler.ScopeHeaderName, scope);
        if (body is not null)
        {
            req.Content = JsonContent.Create(body);
        }

        return req;
    }
}
