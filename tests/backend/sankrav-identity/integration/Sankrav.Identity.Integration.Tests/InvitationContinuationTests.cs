using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Invitations;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Accounts;
using static Sankrav.Identity.Integration.Tests.InvitationJourneyTests;
using static Sankrav.Identity.Integration.Tests.OidcProtocolIntegrationTests;
using static Sankrav.Identity.Integration.Tests.PortalMfaAndSecurityIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class InvitationContinuationTests(SharedPostgresFixture fixture) : IAsyncLifetime
{
    private const string Email = "returning@sankrav.test";
    private const string Password = "synthetic recovery phrase";
    private const string Page = "/Account/Invitation";
    private readonly string _directory = Directory.CreateTempSubdirectory().FullName;
    private readonly Clock _clock = new();
    private IdentityHostFactory _root = null!;
    private WebApplicationFactory<Host.Program> _app = null!;
    private IServiceScope _scope = null!;
    private string _connection = "";
    private AccountSecrets Secrets => _scope.ServiceProvider.GetRequiredService<AccountSecrets>();

    public async ValueTask InitializeAsync()
    {
        var path = Path.Combine(_directory, "host.json");
        var data = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: path);
        _connection = data.HostRuntimeConnectionString;
        _app = CreateSut(data, path);
        _scope = _app.Services.CreateScope();
    }

    private WebApplicationFactory<Host.Program> CreateSut(ProvisionedDatabase db, string path)
    {
        _root = new IdentityHostFactory(_connection, path, db.LatestMigrationId, new QueryCountInterceptor());
        return _root.WithWebHostBuilder(b => b.ConfigureServices(s => s.AddSingleton<TimeProvider>(_clock)));
    }

    public async ValueTask DisposeAsync()
    {
        _scope?.Dispose();
        if (_root != null)
        {
            await _root.DisposeAsync();
        }
        Directory.Delete(_directory, true);
    }

    [Fact]
    public async Task CompletingSignupNearInteractionExpiryStartsFreshSetupAndSlowRecoveryCodeStorageCanReauthenticate()
    {
        using var client = CreateBrowserClient(_app);
        var (ticket, code) = await InviteAsync(3600);
        var form = await OpenAsync(client, ticket);
        _clock.Advance(890);
        using var submit = await PostAsync(client, Page + "?handler=Register", form, Input(code, Password));
        Assert.Equal(HttpStatusCode.Redirect, submit.StatusCode);
        _clock.Advance(280);
        var setup = await client.GetStringAsync(Page);
        var key = setup.Split("data-mfa-key=\"true\">")[1].Split('<')[0].Replace(" ", "", StringComparison.Ordinal);
        var otp = GenerateTotp(key, _clock.GetUtcNow());
        using var confirm = await PostAsync(client, Page + "?handler=Confirm", setup, new() { ["code"] = otp });
        var codes = await confirm.Content.ReadAsStringAsync();
        Assert.True(codes.Contains("shown-once", StringComparison.Ordinal));
        _clock.Advance(301);
        using var expired = await PostAsync(client, Page + "?handler=Continue", codes, []);
        Assert.Equal(Page, expired.Headers.Location?.OriginalString);
        var prompt = await client.GetStringAsync(Page);
        Assert.True(prompt.Contains("Confirm it is you", StringComparison.Ordinal));
        Assert.False(prompt.Contains("Switch account", StringComparison.Ordinal));
        Assert.False(prompt.Contains("shown-once", StringComparison.Ordinal));
        using var reauth = await PostAsync(client, Page + "?handler=Switch", prompt, []);
        var login = await client.GetStringAsync(reauth.Headers.Location);
        using var password = await PostAsync(client, Page + "?handler=Login", login, new() { ["password"] = Password });
        Assert.Equal("/Account/VerifyAdditional", password.Headers.Location?.OriginalString);
        var additional = await client.GetStringAsync(password.Headers.Location);
        var factor = new Dictionary<string, string> { ["code"] = GenerateTotp(key, _clock.GetUtcNow()) };
        using var verified = await PostAsync(client, "/Account/VerifyAdditional?handler=Totp", additional, factor);
        Assert.Equal(Page, verified.Headers.Location?.OriginalString);
        await CheckReturnAsync(client, await client.GetStringAsync(Page));
    }

    [Fact]
    public async Task ReopeningRenewsTheFormButDoesNotExtendAuthenticatorSetup()
    {
        using var client = CreateBrowserClient(_app);
        var (ticket, code) = await InviteAsync(3600);
        await OpenAsync(client, ticket);
        _clock.Advance(890);
        var reopened = await OpenAsync(client, ticket);
        _clock.Advance(20);
        using var submit = await PostAsync(client, Page + "?handler=Register", reopened, Input(code, Password));
        Assert.Equal(HttpStatusCode.Redirect, submit.StatusCode);
        _clock.Advance(290);
        var setup = await OpenAsync(client, ticket);
        Assert.True(setup.Contains("data-mfa-key", StringComparison.Ordinal));
        _clock.Advance(20);
        var expired = await client.GetStringAsync(Page);
        Assert.False(expired.Contains("data-mfa-key", StringComparison.Ordinal));
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM account_factor"));
    }

    [Fact]
    public async Task SetupNeverExtendsTheOfferLifetime()
    {
        using var client = CreateBrowserClient(_app);
        var (ticket, code) = await InviteAsync(60);
        var page = await OpenAsync(client, ticket);
        using var submit = await PostAsync(client, Page + "?handler=Register", page, Input(code, Password));
        var setup = await client.GetStringAsync(submit.Headers.Location);
        var key = setup.Split("data-mfa-key=\"true\">")[1].Split('<')[0].Replace(" ", "", StringComparison.Ordinal);
        _clock.Advance(60);
        var otp = GenerateTotp(key, _clock.GetUtcNow());
        using var blocked = await PostAsync(client, Page + "?handler=Confirm", setup, new() { ["code"] = otp });
        Assert.Equal(HttpStatusCode.BadRequest, blocked.StatusCode);
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM account_factor"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnlyTheMatchingPasswordResetReturnsToTheInvitation(bool originalBrowser)
    {
        await EnrollVerifiedEmailUserAsync(_app, _connection, Email, "Ravi");
        _clock.Advance(70);
        using var client = CreateBrowserClient(_app);
        using var other = CreateBrowserClient(_app);
        var (ticket, _) = await InviteAsync(3600);
        var page = await OpenAsync(client, ticket);
        Assert.True(page.Contains("Forgot password?", StringComparison.Ordinal));
        Assert.False(page.Contains("/Account/Passkeys", StringComparison.Ordinal));
        using var altered = await PostAsync(client, Page + "?handler=Forgot", page, new() { ["destination"] = "other@sankrav.test" });
        Assert.Equal(HttpStatusCode.BadRequest, altered.StatusCode);
        using var sent = await PostAsync(client, Page + "?handler=Forgot", page, []);
        var status = await sent.Content.ReadAsStringAsync();
        Assert.True(status.Contains("reset link", StringComparison.Ordinal));
        var destination = Secrets.Open(await ScalarAsync<byte[]>("SELECT payload FROM account_delivery WHERE challenge IS NOT NULL"));
        Assert.Equal(Email, destination.Recipient);
        var reset = destination.Body.Split("#Reset.")[1].Split('.');
        var browser = originalBrowser ? client : other;
        var verify = await browser.GetStringAsync("/Account/Verify");
        var resetForm = new Dictionary<string, string>
        {
            ["id"] = reset[0],
            ["purpose"] = "Reset",
            ["value"] = reset[1][..64],
            ["password"] = Password,
        };
        using var completed = await PostAsync(browser, "/Account/Verify", verify, resetForm);
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM identity_provider_sessions"));
        if (!originalBrowser)
        {
            Assert.Equal(HttpStatusCode.OK, completed.StatusCode);
            Assert.Null(completed.Headers.Location);
            return;
        }
        Assert.Equal(Page, completed.Headers.Location?.OriginalString);
        var back = await client.GetStringAsync(Page);
        Assert.False(back.Contains(Email, StringComparison.Ordinal));
        using var login = await PostAsync(client, Page + "?handler=Login", back, new() { ["password"] = Password });
        Assert.Equal(Page, login.Headers.Location?.OriginalString);
        Assert.True((await client.GetStringAsync(Page)).Contains("data-mfa-key", StringComparison.Ordinal));
    }

    private async Task<(string Link, string Code)> InviteAsync(int seconds)
    {
        var offer = new InvitationReference(Guid.NewGuid(), 1, "local:Simulated:");
        var input = new RegisterInvitation(offer, Email, _clock.GetUtcNow().AddSeconds(seconds), "join");
        var service = _scope.ServiceProvider.GetRequiredService<IProductInvitationService>();
        Assert.NotNull(await service.RegisterAsync("messages-sim", "messages-sim-web-local", input, default));
        var payload = await ScalarAsync<byte[]>(
            "SELECT payload FROM account_delivery WHERE id IN (SELECT mail_id FROM identity_invitation)");
        var body = Secrets.Open(payload).Body;
        return (body.Split("/Account/Invitation#")[1][..80], body.Split("Invitation code: ")[1][..8]);
    }

    private async Task<T> ScalarAsync<T>(string sql)
    {
        await using var connection = new NpgsqlConnection(_connection);
        await connection.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, connection);
        return Assert.IsType<T>(await cmd.ExecuteScalarAsync());
    }

    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(int seconds) => _now = _now.AddSeconds(seconds);
    }
}
