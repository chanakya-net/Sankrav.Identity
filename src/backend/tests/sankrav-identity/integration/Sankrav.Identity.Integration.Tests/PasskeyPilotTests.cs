using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Invitations;
using Sankrav.Identity.Infrastructure.Accounts;
using static Sankrav.Identity.Integration.Tests.PortalMfaAndSecurityIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PasskeyPilotTests(SharedPostgresFixture fixture)
{
    private const string Route = "/Account/Passkeys";
    private const string Email = "key.pilot@sankrav.test";

    [Fact]
    public async Task WebAuthnRequiresTheOriginalCeremonyAndHonorsRemoval()
    {
        using var folder = new TemporarySecrets();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: folder.Path);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, folder.Path, db.LatestMigrationId, new QueryCountInterceptor());
        await using var app = CreateSut(host);
        using var owner = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        Assert.Equal(HttpStatusCode.NotFound, (await owner.GetAsync(Route)).StatusCode);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE identity_feature_switches SET enabled=true WHERE name='passkeys'";
        await cmd.ExecuteNonQueryAsync();
        await EnrollUserAsync(app, db.HostRuntimeConnectionString, Email, "Pilot");
        await SignInViaPortalAsync(owner, Email, "synthetic portal mfa phrase");
        var html = await owner.GetStringAsync(Route);
        var csrf = StubOidcClient.ExtractAntiforgeryToken(html);
        var registration = await PostAsync(owner, "Options", csrf, false);
        registration.EnsureSuccessStatusCode();
        using var device = Process.Start(new ProcessStartInfo("node", "src/frontend/identity-admin/tests/virtual-passkey.mjs")
        {
            WorkingDirectory = fixture.RepoRoot,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false
        })!;
        try
        {
            var credential = await CeremonyAsync(device, registration);
            var accepted = await PostAsync(owner, "Finish", csrf, false, credential);
            Assert.Equal(HttpStatusCode.Redirect, accepted.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(owner, "Finish", csrf, false, credential)).StatusCode);
            Assert.Contains("Device label", await owner.GetStringAsync(Route), StringComparison.Ordinal);
            using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
            var anon = StubOidcClient.ExtractAntiforgeryToken(await browser.GetStringAsync(Route + "?login=true"));
            var assertion = await CeremonyAsync(device, await PostAsync(browser, "Options", anon, true));
            var signed = await PostAsync(browser, "Finish", anon, true, assertion);
            Assert.Equal(HttpStatusCode.Redirect, signed.StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Account/Security")).StatusCode);
            await CheckInvitedPasskeyAsync(app, db, device);
            cmd.CommandText = "SELECT id FROM identity_passkey WHERE revoked IS NULL";
            var id = (Guid)(await cmd.ExecuteScalarAsync())!;
            await ManageAsync(owner, csrf, id, false);
            Assert.Contains("New label", await owner.GetStringAsync(Route), StringComparison.Ordinal);
            await ManageAsync(owner, csrf, id, true);
            Assert.Equal(HttpStatusCode.Redirect, (await owner.GetAsync(Route)).StatusCode);
            Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/Account/Security")).StatusCode);
            cmd.CommandText = """
                SELECT count(*) FROM account_delivery d JOIN identity_passkey k ON k.actor=d.actor
                WHERE d.challenge IS NULL AND d.due>=k.created AND k.id=$1
                """;
            cmd.Parameters.AddWithValue(id);
            Assert.Equal(2L, await cmd.ExecuteScalarAsync());
            using var retry = OidcProtocolIntegrationTests.CreateBrowserClient(app);
            var fresh = StubOidcClient.ExtractAntiforgeryToken(await retry.GetStringAsync(Route + "?login=true"));
            var removed = await CeremonyAsync(device, await PostAsync(retry, "Options", fresh, true));
            Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(retry, "Finish", fresh, true, removed)).StatusCode);
        }
        finally
        {
            device.StandardInput.Close();
            if (!device.WaitForExit(5000))
            {
                device.Kill(entireProcessTree: true);
            }
        }
    }

    private static async Task CheckInvitedPasskeyAsync(
        WebApplicationFactory<Host.Program> app,
        ProvisionedDatabase db,
        Process device)
    {
        using var scope = app.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IProductInvitationService>();
        var input = new Contracts.RegisterInvitation(
            new(Guid.NewGuid(), 1, "local:Simulated:"), Email, DateTimeOffset.UtcNow.AddHours(1), "join");
        var invitation = await service.RegisterAsync("messages-sim", "messages-sim-web-local", input, default);
        Assert.NotNull(invitation);
        await using var connection = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await connection.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT payload FROM account_delivery WHERE actor=@id", connection);
        cmd.Parameters.AddWithValue("id", invitation.ChallengeId);
        var bytes = Assert.IsType<byte[]>(await cmd.ExecuteScalarAsync());
        var message = scope.ServiceProvider.GetRequiredService<AccountSecrets>().Open(bytes);
        var ticket = message.Body.Split("/Account/Invitation#")[1][..80];
        using var client = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var form = await InvitationJourneyTests.OpenAsync(client, ticket);
        Assert.True(form.Contains("/Account/Passkeys?login=true", StringComparison.Ordinal));
        const string page = "/Account/Invitation";
        const string query = "&returnUrl=%2FAccount%2FInvitation";
        var login = await client.GetStringAsync(Route + "?login=true" + query);
        var fields = new Dictionary<string, string> { ["login"] = "true" };
        using var options = await InvitationJourneyTests.PostAsync(client, Route + "?handler=Options" + query, login, fields);
        fields.Add("credential", await CeremonyAsync(device, options));
        using var response = await InvitationJourneyTests.PostAsync(client, Route + "?handler=Finish" + query, login, fields);
        Assert.Equal(page, response.Headers.Location?.OriginalString);
        var ready = await client.GetStringAsync(page);
        Assert.True(ready.Contains("Set up authenticator app", StringComparison.Ordinal));
        Assert.False(ready.Contains("invitation-continue", StringComparison.Ordinal));
    }

    [Fact]
    public async Task PasswordResetRetiresKeysAndDisabledRegistrationRejectsCeremonies()
    {
        using var folder = new TemporarySecrets();
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: folder.Path);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, folder.Path, db.LatestMigrationId, new QueryCountInterceptor());
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow);
        await using var app = host.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(clock)));
        var id = await EnrollUserAsync(app, db.HostRuntimeConnectionString, Email, "Pilot");
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(app);
        var csrf = StubOidcClient.ExtractAntiforgeryToken(await browser.GetStringAsync("/Account/SignIn"));
        Assert.Equal(HttpStatusCode.NotFound, (await PostAsync(browser, "Options", csrf, false)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(browser, "Finish", csrf, true)).StatusCode);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO identity_passkey(credential_id,public_key,created,actor,rp,label,sign_count,backup_eligible,backed_up)
            VALUES ('test-key','test-public',now(),$1,'accounts.sankrav.test','test',0,false,false)
            """;
        cmd.Parameters.AddWithValue(id);
        await cmd.ExecuteNonQueryAsync();
        clock.Advance(TimeSpan.FromSeconds(70));
        await ResetAsync(app, db.HostRuntimeConnectionString);
        cmd.CommandText = "SELECT revoked IS NOT NULL FROM identity_passkey WHERE actor=$1";
        Assert.True((bool)(await cmd.ExecuteScalarAsync())!);
    }

    private static async Task ResetAsync(WebApplicationFactory<Host.Program> app, string connectionString)
    {
        using var scope = app.Services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var secrets = scope.ServiceProvider.GetRequiredService<AccountSecrets>();
        var origin = new RequestOrigin("portal", "reset-net");
        var request = (await accounts.RequestAsync(new ProofRequest(ProofPurpose.Reset, Email, origin), default)).Value;
        var link = await ReadChallengeLinkSecretAsync(connectionString, secrets, request);
        var result = await accounts.ResetAsync(new Proof(request, ProofPurpose.Reset, link), "new synthetic passphrase", origin, default);
        Assert.False(result.IsError);
    }

    private static WebApplicationFactory<Host.Program> CreateSut(IdentityHostFactory host) =>
        host.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("PasskeyPilot:Visible", "true");
            builder.UseSetting("PasskeyPilot:Enroll", "true");
            builder.UseSetting("PasskeyPilot:Authenticate", "true");
        });

    private static async Task<string> CeremonyAsync(Process device, HttpResponseMessage options)
    {
        options.EnsureSuccessStatusCode();
        await device.StandardInput.WriteLineAsync(await options.Content.ReadAsStringAsync());
        await device.StandardInput.FlushAsync();
        return await device.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20))
            ?? throw new InvalidOperationException("Chromium virtual authenticator failed.");
    }

    private static async Task<HttpResponseMessage> PostAsync(
        HttpClient browser, string handler, string csrf, bool login, string credential = "")
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = csrf,
            ["login"] = login ? "true" : "false",
            ["credential"] = credential,
            ["label"] = "Device label"
        });
        return await browser.PostAsync(Route + "?handler=" + handler, form);
    }

    private static async Task ManageAsync(HttpClient owner, string csrf, Guid id, bool remove)
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = csrf,
            ["id"] = id.ToString(),
            ["label"] = "New label",
            ["remove"] = remove ? "true" : "false"
        });
        Assert.Equal(HttpStatusCode.Redirect, (await owner.PostAsync(Route + "?handler=Manage", form)).StatusCode);
    }

    private sealed class TemporarySecrets : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory();
        internal string Path => System.IO.Path.Combine(_dir.FullName, "host.json");
        public void Dispose() => _dir.Delete(recursive: true);
    }
}
