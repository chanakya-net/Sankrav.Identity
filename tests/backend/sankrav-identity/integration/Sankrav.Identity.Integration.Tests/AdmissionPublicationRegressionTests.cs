using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class AdmissionPublicationRegressionTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string OldRedirect = "https://stub.sankrav.test/signin-callback";
    private const string NewRedirect = "https://stub.sankrav.test/updated-callback";
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;

    [Fact]
    public async Task StagedUpdatePreservesProductServiceAndIndependentHoldUntilExplicitShutdown()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: secrets);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        using var client = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var provider = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var sim = (await provider.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "messages-sim", default)).Value;
        var meta = (await provider.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "messages-metatest", default)).Value;
        var statusBody = JsonSerializer.Serialize(new StatusRequest([new Binding(Guid.NewGuid().ToString("D"), "unknown")]),
            ContractJson.Default.StatusRequest);
        var registry = host.Services.GetRequiredService<IClientRegistryReader>();
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        // Staging is separate from the effective registration. A sign-in hold preserves product service access.
        cmd.CommandText = """
            WITH registered AS (
                UPDATE identity_client_registrations SET management_authority='managed',active_revision=1,admission_held=true
                WHERE client_id='messages-sim-web-local' RETURNING client_id,product,active_revision
            ), pending AS (
                INSERT INTO identity_registration_drafts(id,client_id,product,base_revision,candidate,proposer,reason,recorded_at,state)
                SELECT gen_random_uuid(),client_id,product,active_revision,'{}',gen_random_uuid(),'staged update',now(),'published'
                FROM registered RETURNING id
            )
            INSERT INTO identity_publication_stage(draft_id,digest,versions,staged_at)
            SELECT id,'fixture','{}',now() FROM pending
            """;
        Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
        registry.Invalidate();
        await AssertProductStatusAsync(client, sim, statusBody, HttpStatusCode.OK);
        await AssertProductStatusAsync(client, meta, statusBody, HttpStatusCode.Unauthorized);
        var pkce = StubOidcClient.CreatePkce();
        var authorize = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "messages-sim-web-local", "https://messages.sankrav.test:5187/auth/identity/callback",
            "openid", "state", "nonce", pkce.Challenge));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync(authorize)).StatusCode);
        var signIn = "/Account/SignIn?returnUrl=" + Uri.EscapeDataString(authorize);
        var blocked = await client.GetAsync(signIn);
        Assert.Equal(HttpStatusCode.Redirect, blocked.StatusCode);
        Assert.Equal(authorize, blocked.Headers.Location!.OriginalString);
        var admin = host.Services.GetRequiredService<IClientRegistryAdmin>();
        Assert.False((await admin.SetDisabledAsync("messages-sim-web-local", true, "operator", "incident", default)).IsError);
        await AssertProductStatusAsync(client, sim, statusBody, HttpStatusCode.Unauthorized);
    }

    private static async Task AssertProductStatusAsync(HttpClient client, string credential, string body, HttpStatusCode expected)
    {
        using var response = await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(client, "/api/v1/status", body, credential);
        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task AuthoritativeAdmissionOverrulesStaleLibraryApplicationMetadataWithoutNotifications()
    {
        var secrets = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: secrets);
        await using var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
        using var host = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("OidcServer:ClientCacheTtlSeconds", "300");
            builder.UseSetting("OidcServer:EnableRegistryNotifications", "false");
        });
        using var client = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var old = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", OldRedirect, "openid", "state", "nonce", StubOidcClient.CreatePkce().Challenge));
        Assert.Equal(HttpStatusCode.Redirect, (await client.GetAsync(old)).StatusCode);
        await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE identity_client_registrations SET redirect_uris=ARRAY[@uri] WHERE client_id='stub-web';
            UPDATE "OpenIddictApplications" SET "RedirectUris"=to_json(ARRAY[@uri])::text WHERE "ClientId"='stub-web'
            """;
        cmd.Parameters.AddWithValue("uri", NewRedirect);
        await cmd.ExecuteNonQueryAsync();
        var pkce = StubOidcClient.CreatePkce();
        var fresh = StubOidcClient.BuildAuthorizeUrl(new AuthorizeParams(
            "stub-web", NewRedirect, "openid", "new-state", "new-nonce", pkce.Challenge));
        Assert.Equal(HttpStatusCode.Redirect, (await client.GetAsync(fresh)).StatusCode);
        Assert.NotEqual(HttpStatusCode.Redirect, (await client.GetAsync(old)).StatusCode);
    }

    public void Dispose() => Directory.Delete(_temp, recursive: true);
}
