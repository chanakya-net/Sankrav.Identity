using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Invitations;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class InvitationJourneyTests(SharedPostgresFixture fixture) : IAsyncLifetime
{
    private const string Email = "new.recipient@sankrav.test";
    private const string Password = "Synthetic invitation password";
    private const string Other = "Other pending password";
    private const string Page = "/Account/Invitation";
    private const string Client = "messages-sim-web-local";
    private const string Product = "messages-sim";
    private readonly string _directory = Directory.CreateTempSubdirectory().FullName;
    private readonly Clock _clock = new();
    private IdentityHostFactory _root = null!;
    private WebApplicationFactory<Host.Program> _app = null!;
    private IServiceScope _scope = null!;
    private string _connection = "";
    private AccountSecrets Secrets => _scope.ServiceProvider.GetRequiredService<AccountSecrets>();
    private IAccountOperations Accounts => _scope.ServiceProvider.GetRequiredService<IAccountOperations>();
    private IProductInvitationService Invitations => _scope.ServiceProvider.GetRequiredService<IProductInvitationService>();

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
    public async Task NumericEmailVerificationLeadsToWorkingPasswordSignIn()
    {
        using var client = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var request = await client.GetStringAsync("/Account/Create");
        var fields = Input("", Password);
        fields.Remove("code");
        fields.Add("destination", Email);
        using var submit = await PostAsync(client, "/Account/Create", request, fields);
        var path = submit.Headers.Location!.OriginalString;
        var verify = await client.GetStringAsync(path);
        var challenge = await ScalarAsync<Guid>("SELECT challenge FROM account_delivery WHERE challenge IS NOT NULL");
        var mail = Secrets.Open(await ScalarAsync<byte[]>("SELECT payload FROM account_delivery")).Body;
        var proof = new Dictionary<string, string>
        {
            ["purpose"] = "Enrollment",
            ["id"] = challenge.ToString("D"),
            ["value"] = mail.Split('\n')[0][^6..],
        };
        using var submitted = await PostAsync(client, path, verify, proof);
        var confirmation = await submitted.Content.ReadAsStringAsync();
        Assert.True(confirmation.Contains("All set", StringComparison.Ordinal));
        Assert.True(confirmation.Contains("Sign in to continue.", StringComparison.Ordinal));
        var destination = confirmation.Split("class=\"btn-link\" href=\"")[1].Split('"')[0];
        Assert.Equal("/Account/SignIn", destination);
        var login = await client.GetStringAsync(destination);
        var credentials = new Dictionary<string, string> { ["identifier"] = Email, ["password"] = Password };
        using var signedIn = await PostAsync(client, destination, login, credentials);
        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);
        Assert.Contains("You signed in", await client.GetStringAsync(signedIn.Headers.Location));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OneInvitationProofCreatesOnlyIntendedAccountAndResumesAfterMfa(bool anotherRegistration)
    {
        var request = new ProofRequest(
            ProofPurpose.Enrollment, Email, new RequestOrigin("portal", "test"),
            new Registration("Unverified claimant", "en-IN", true), Other);
        if (anotherRegistration)
        {
            Assert.False((await Accounts.RequestAsync(request, default)).IsError);
            _clock.Advance(70);
        }
        var (link, code) = await InviteAsync();
        using var client = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var form = await OpenAsync(client, link);
        Assert.False(form.Contains(Email, StringComparison.OrdinalIgnoreCase));
        Assert.False(form.Contains(link, StringComparison.Ordinal));
        var tampered = Input(code, Password);
        tampered.Add("destination", "someoneelse@sankrav.test");
        using var substituted = await PostAsync(client, Page + "?handler=Register", form, tampered);
        Assert.Equal(HttpStatusCode.BadRequest, substituted.StatusCode);
        using var invalid = await PostAsync(client, Page + "?handler=Register", form, Input("not-valid", Password));
        Assert.Equal(HttpStatusCode.OK, invalid.StatusCode);
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM account_contact WHERE state='verified'"));
        using var registered = await PostAsync(client, Page + "?handler=Register", form, Input(code, Password));
        Assert.Equal(HttpStatusCode.Redirect, registered.StatusCode);
        Assert.Equal(1, await ScalarAsync<long>("SELECT count(*) FROM account_contact WHERE state='verified'"));
        Assert.Equal(1, await ScalarAsync<long>("SELECT count(*) FROM account_delivery"));
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM account_challenge WHERE pending_hash IS NOT NULL"));
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM identity_provider_sessions"));
        Assert.Equal("Ravi", await ScalarAsync<string>(
            "SELECT display_name FROM \"AspNetUsers\" WHERE \"Id\" IN (SELECT actor FROM account_contact)"));
        Assert.True((await Accounts.SignInAsync(Email, Other, request.Origin, default)).IsError);
        Assert.False((await Accounts.SignInAsync(Email, Password, request.Origin, default)).IsError);
        using var repeated = await PostAsync(client, Page + "?handler=Register", form, Input(code, Other));
        Assert.Equal(HttpStatusCode.BadRequest, repeated.StatusCode);
        var setup = await client.GetStringAsync(registered.Headers.Location);
        await ConfirmAsync(client, setup);
    }

    [Fact]
    public async Task ExistingOwnerKeepsPasswordAndAuthenticatorAndReturnsToTheSameOffer()
    {
        var origin = new RequestOrigin("portal", "test");
        var request = new ProofRequest(ProofPurpose.Enrollment, Email, origin, new Registration("Ravi", "en-IN", true), Password);
        var challenge = await Accounts.RequestAsync(request, default);
        var mail = Secrets.Open(await ScalarAsync<byte[]>("SELECT payload FROM account_delivery")).Body;
        var proof = new Application.Accounts.Proof(challenge.Value, ProofPurpose.Enrollment, mail.Split('\n')[0][^6..]);
        var verified = (await Accounts.VerifyAsync(proof, origin, default)).Value;
        var mfa = _scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        var enrollment = mfa.BeginEnrollment("Synthetic", "Identity");
        var otp = PortalMfaAndSecurityIntegrationTests.GenerateTotp(enrollment.SharedKeyBase32, _clock.GetUtcNow());
        var result = await mfa.ConfirmEnrollmentAsync(
            new(verified.Actor, verified.Revision, enrollment.SharedKeyBase32, otp, "Authenticator"), default);
        Assert.False(result.IsError);
        _clock.Advance(70);
        var (ticket, code) = await InviteAsync();
        using var client = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var page = await OpenAsync(client, ticket);
        using var create = await PostAsync(client, Page + "?handler=Register", page, Input(code, Other));
        Assert.Equal(HttpStatusCode.OK, create.StatusCode);
        Assert.Equal(0, await ScalarAsync<int>(
            "SELECT \"AccessFailedCount\" FROM \"AspNetUsers\" WHERE \"Id\" IN (SELECT actor FROM account_contact)"));
        using var signed = await PostAsync(client, Page + "?handler=Login", page, new() { ["password"] = Password });
        Assert.Equal("/Account/VerifyAdditional", signed.Headers.Location?.OriginalString);
        var authPage = await client.GetStringAsync(signed.Headers.Location);
        var value = PortalMfaAndSecurityIntegrationTests.GenerateTotp(enrollment.SharedKeyBase32, _clock.GetUtcNow());
        using var totp = await PostAsync(client, "/Account/VerifyAdditional?handler=Totp", authPage, new() { ["code"] = value });
        Assert.Equal(Page, totp.Headers.Location?.OriginalString);
        // Simulate continuation on another replica whose clock is slightly behind the MFA host.
        _clock.Advance(-5);
        using var ready = await client.GetAsync(Page);
        AssertRegisteredReturnOrigin(ready);
        await CheckReturnAsync(client, await ready.Content.ReadAsStringAsync());
        Assert.Equal(1, await ScalarAsync<long>("SELECT count(*) FROM account_factor WHERE state='active'"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ActiveBrowserRequiresTheInvitedOwnerAndExplicitSetup(bool matches)
    {
        var signedIn = matches ? Email : "other@sankrav.test";
        await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(_app, _connection, signedIn, "Test person");
        _clock.Advance(70);
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, signedIn, "synthetic oidc phrase");
        var (link, _) = await InviteAsync();
        var page = await OpenAsync(browser, link);
        Assert.False(page.Contains("invitation-register", StringComparison.Ordinal));
        Assert.False(page.Contains("invitation-continue", StringComparison.Ordinal));
        Assert.True(page.Contains("Switch account", StringComparison.Ordinal));
        using var enroll = await PostAsync(browser, Page + "?handler=Begin", page, []);
        if (matches)
        {
            Assert.Equal(HttpStatusCode.Redirect, enroll.StatusCode);
            await ConfirmAsync(browser, await browser.GetStringAsync(Page));
            return;
        }
        Assert.Equal(HttpStatusCode.BadRequest, enroll.StatusCode);
        using var wrong = await PostAsync(browser, Page + "?handler=Continue", page, []);
        Assert.Equal(Page, wrong.Headers.Location?.OriginalString);
        using var change = await PostAsync(browser, Page + "?handler=Switch", page, []);
        Assert.Equal(Page, change.Headers.Location?.OriginalString);
        Assert.True((await browser.GetStringAsync(Page)).Contains("invitation-register", StringComparison.Ordinal));
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM identity_invitation WHERE actor IS NOT NULL"));
    }

    [Fact]
    public async Task ResendingRotatesProofAndPreviouslyOpenedFormsCannotRegister()
    {
        var (ticket, code) = await InviteAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var original = await OpenAsync(browser, ticket);
        var fresh = await OpenAsync(browser, ticket);
        using var stale = await PostAsync(browser, Page + "?handler=Register", original, Input(code, Password));
        Assert.Equal(HttpStatusCode.BadRequest, stale.StatusCode);
        using var limited = await PostAsync(browser, Page + "?handler=Resend", fresh, []);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, limited.StatusCode);
        _clock.Advance(70);
        using var resend = await PostAsync(browser, Page + "?handler=Resend", fresh, []);
        Assert.Equal(HttpStatusCode.OK, resend.StatusCode);
        Assert.True((await resend.Content.ReadAsStringAsync()).Contains("latest invitation email", StringComparison.Ordinal));
        using var old = await PostAsync(browser, Page + "?handler=Open", fresh, new() { ["ticket"] = ticket });
        Assert.Equal(HttpStatusCode.OK, old.StatusCode);
        Assert.False((await old.Content.ReadAsStringAsync()).Contains("invitation-register", StringComparison.Ordinal));
        var mail = Secrets.Open(await ScalarAsync<byte[]>("SELECT payload FROM account_delivery")).Body;
        var valid = await OpenAsync(browser, mail.Split("/Account/Invitation#")[1][..80]);
        using var cancel = await PostAsync(browser, Page + "?handler=Cancel", valid, []);
        Assert.Equal("/Account/SignIn", cancel.Headers.Location?.OriginalString);
        Assert.False((await browser.GetStringAsync(Page)).Contains("invitation-register", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SetupTimeoutRequiresPasswordForTheSameAccountWithoutRegisteringAgain()
    {
        var (ticket, code) = await InviteAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var page = await OpenAsync(browser, ticket);
        using var weak = await PostAsync(browser, Page + "?handler=Register", page, Input(code, "password"));
        Assert.True((await weak.Content.ReadAsStringAsync()).Contains("breach", StringComparison.Ordinal));
        using var registered = await PostAsync(browser, Page + "?handler=Register", page, Input(code, Password));
        Assert.Equal(HttpStatusCode.Redirect, registered.StatusCode);
        var enrollment = await browser.GetStringAsync(Page);
        _clock.Advance(301);
        using var expired = await PostAsync(browser, Page + "?handler=Confirm", enrollment, new() { ["code"] = "000000" });
        Assert.Equal(HttpStatusCode.BadRequest, expired.StatusCode);
        var resume = await OpenAsync(browser, ticket);
        Assert.False(resume.Contains("invitation-register", StringComparison.Ordinal));
        using var duplicate = await PostAsync(browser, Page + "?handler=Register", resume, Input(code, Other));
        Assert.Equal(HttpStatusCode.OK, duplicate.StatusCode);
        using var login = await PostAsync(browser, Page + "?handler=Login", resume, new() { ["password"] = Password });
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        await ConfirmAsync(browser, await browser.GetStringAsync(Page));
        Assert.Equal(1, await ScalarAsync<long>("SELECT count(*) FROM account_contact WHERE state='verified'"));
    }

    [Fact]
    public async Task TwoBrowsersRacingToCreateOneAccountCannotReplaceTheWinningPassword()
    {
        var (ticket, code) = await InviteAsync();
        using var first = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        using var other = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var original = await OpenAsync(first, ticket);
        var competing = await OpenAsync(other, ticket);
        var results = await Task.WhenAll(
            PostAsync(first, Page + "?handler=Register", original, Input(code, Password)),
            PostAsync(other, Page + "?handler=Register", competing, Input(code, Other)));
        using var a = results[0];
        using var b = results[1];
        Assert.Single(results, r => r.StatusCode == HttpStatusCode.Redirect);
        Assert.Single(results, r => r.StatusCode == HttpStatusCode.OK);
        var password = a.StatusCode == HttpStatusCode.Redirect ? Password : Other;
        Assert.False((await Accounts.SignInAsync(Email, password, new RequestOrigin("portal", "test"), default)).IsError);
        Assert.Equal(1, await ScalarAsync<long>("SELECT count(*) FROM account_contact WHERE state='verified'"));
        Assert.Equal(1, await ScalarAsync<long>("SELECT count(*) FROM identity_invitation WHERE code_digest IS NULL"));
    }

    [Fact]
    public async Task FiveWrongCodesBlockEvenTheOriginalProofUntilResend()
    {
        var (ticket, code) = await InviteAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var form = await OpenAsync(browser, ticket);
        for (var i = 0; i < 5; i++)
        {
            var incorrect = code == "00000000" ? "00000001" : "00000000";
            using var denied = await PostAsync(browser, Page + "?handler=Register", form, Input(incorrect, Password));
            Assert.Equal(HttpStatusCode.OK, denied.StatusCode);
            var message = await denied.Content.ReadAsStringAsync();
            Assert.True(message.Contains("Check the invitation code.", StringComparison.Ordinal));
            Assert.False(message.Contains(Password, StringComparison.Ordinal));
        }
        using var blocked = await PostAsync(browser, Page + "?handler=Register", form, Input(code, Password));
        Assert.Equal(HttpStatusCode.OK, blocked.StatusCode);
        Assert.Equal(5, await ScalarAsync<int>("SELECT attempts FROM identity_invitation"));
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM account_contact"));
    }

    [Fact]
    public async Task ProtectedPendingRegistrationCannotBeActivatedByInvitation()
    {
        var request = new ProofRequest(
            ProofPurpose.Enrollment,
            Email,
            new RequestOrigin("portal", "test"),
            new Registration("Earlier registration", "en-IN", true),
            Other);
        Assert.False((await Accounts.RequestAsync(request, default)).IsError);
        var actor = await ScalarAsync<Guid>("SELECT actor FROM account_contact");
        Assert.False((await Accounts.ProtectAsync(actor, default)).IsError);
        _clock.Advance(70);
        var (ticket, code) = await InviteAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var page = await OpenAsync(browser, ticket);
        using var blocked = await PostAsync(browser, Page + "?handler=Register", page, Input(code, Password));
        Assert.Equal(HttpStatusCode.OK, blocked.StatusCode);
        Assert.Equal("pending", await ScalarAsync<string>("SELECT state FROM account_contact"));
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM identity_provider_sessions"));
    }

    [Fact]
    public async Task SigningOutInAnotherTabDiscardsSetupBoundToThatSessionAndAllowsNormalLogin()
    {
        await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(_app, _connection, Email, "Test person");
        _clock.Advance(70);
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(browser, Email, "synthetic oidc phrase");
        var (link, _) = await InviteAsync();
        var page = await OpenAsync(browser, link);
        using var enroll = await PostAsync(browser, Page + "?handler=Begin", page, []);
        Assert.Equal(HttpStatusCode.Redirect, enroll.StatusCode);
        var setup = await browser.GetStringAsync(Page);
        Assert.Contains("copy-setup-key", setup, StringComparison.Ordinal);
        Assert.Contains("otpauth://totp/", setup, StringComparison.Ordinal);
        Assert.True(setup.Contains("data-mfa-key", StringComparison.Ordinal));
        using var logout = await PostAsync(browser, "/Account/Devices?handler=SignOutHere", setup, []);
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        var resume = await browser.GetStringAsync(Page);
        Assert.False(resume.Contains("data-mfa-key", StringComparison.Ordinal));
        using var wrong = await PostAsync(browser, Page + "?handler=Login", resume, new() { ["password"] = Other });
        Assert.True((await wrong.Content.ReadAsStringAsync()).Contains("Unable to sign in", StringComparison.Ordinal));
        var credentials = new Dictionary<string, string> { ["password"] = "synthetic oidc phrase" };
        using var signedIn = await PostAsync(browser, Page + "?handler=Login", resume, credentials);
        Assert.Equal(Page, signedIn.Headers.Location?.OriginalString);
        var current = await browser.GetStringAsync(Page);
        Assert.True(current.Contains("data-mfa-key", StringComparison.Ordinal));
        await ConfirmAsync(browser, current);
    }

    [Fact]
    public async Task UnexpectedInputAndMissingInteractionNeverStartAuthenticationOrSendNewMail()
    {
        var (ticket, _) = await InviteAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var page = await browser.GetStringAsync(Page);
        using var altered = await PostAsync(browser, Page + "?handler=Open", page, new() { ["ticket"] = ticket, ["role"] = "admin" });
        Assert.Equal(HttpStatusCode.BadRequest, altered.StatusCode);
        using var malformed = await PostAsync(browser, Page + "?handler=Open", page, new() { ["ticket"] = "invalid" });
        Assert.True((await malformed.Content.ReadAsStringAsync()).Contains("latest invitation email", StringComparison.Ordinal));
        foreach (var action in new[] { "Login", "Register", "Begin", "Confirm", "Resend", "Switch", "Cancel" })
        {
            using var reply = await PostAsync(browser, Page + "?handler=" + action, page, []);
            Assert.Equal(HttpStatusCode.BadRequest, reply.StatusCode);
        }
        Assert.Equal(1, await ScalarAsync<long>("SELECT count(*) FROM account_delivery"));
        Assert.Equal(0, await ScalarAsync<long>("SELECT count(*) FROM identity_provider_sessions"));
    }

    [Fact]
    public async Task ExpiryToleratesBoundedProductSkewWithoutExtendingTheActualDeadline()
    {
        var offer = new InvitationReference(Guid.NewGuid(), 1, "local:Simulated:");
        var now = _clock.GetUtcNow();
        var input = new RegisterInvitation(offer, Email, now.AddHours(24).AddSeconds(60), "join");
        Assert.Null(await Invitations.RegisterAsync(Product, Client, input with { Expires = now }, default));
        Assert.Null(await Invitations.RegisterAsync(Product, Client, input with { Expires = input.Expires.AddSeconds(1) }, default));
        Assert.NotNull(await Invitations.RegisterAsync(Product, Client, input, default));
        var deadline = await ScalarAsync<DateTime>("SELECT expires FROM identity_invitation");
        Assert.Equal(input.Expires.ToUnixTimeSeconds(), new DateTimeOffset(deadline).ToUnixTimeSeconds());
    }

    [Fact]
    public async Task ConcurrentEnrollmentRetiresTheSetupKeyAndOffersSignIn()
    {
        var (ticket, code) = await InviteAsync();
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(_app);
        var page = await OpenAsync(browser, ticket);
        using var registered = await PostAsync(browser, Page + "?handler=Register", page, Input(code, Password));
        var form = await browser.GetStringAsync(registered.Headers.Location);
        var key = form.Split("data-mfa-key=\"true\">")[1].Split('<')[0].Replace(" ", "", StringComparison.Ordinal);
        var otp = PortalMfaAndSecurityIntegrationTests.GenerateTotp(key, _clock.GetUtcNow());
        var login = await Accounts.SignInAsync(Email, Password, new RequestOrigin("test", "browser"), default);
        var other = _scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        var enrollment = other.BeginEnrollment("Synthetic", "Sankrav");
        var proof = PortalMfaAndSecurityIntegrationTests.GenerateTotp(enrollment.SharedKeyBase32, _clock.GetUtcNow());
        var result = await other.ConfirmEnrollmentAsync(
            new(login.Value.Actor, login.Value.Revision, enrollment.SharedKeyBase32, proof, "Authenticator"), default);
        Assert.False(result.IsError);
        using var rejected = await PostAsync(browser, Page + "?handler=Confirm", form, new() { ["code"] = otp });
        Assert.False((await rejected.Content.ReadAsStringAsync()).Contains("data-mfa-key", StringComparison.Ordinal));
        var retry = await browser.GetStringAsync(Page);
        Assert.False(retry.Contains("data-mfa-key", StringComparison.Ordinal));
        Assert.True(retry.Contains("invitation-login", StringComparison.Ordinal));
    }

    private async Task ConfirmAsync(HttpClient client, string setup)
    {
        var key = setup.Split("data-mfa-key=\"true\">")[1].Split('<')[0].Replace(" ", "", StringComparison.Ordinal);
        Assert.True(TotpAlgorithm.TryBase32Decode(key, out var bytes));
        var step = _clock.GetUtcNow().ToUnixTimeSeconds() / 30;
        var otp = TotpAlgorithm.ComputeCode(bytes, step);
        using var incorrect = await PostAsync(client, Page + "?handler=Confirm", setup, new() { ["code"] = "bad" });
        Assert.Equal(HttpStatusCode.OK, incorrect.StatusCode);
        using var confirm = await PostAsync(client, Page + "?handler=Confirm", setup, new() { ["code"] = otp });
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        AssertRegisteredReturnOrigin(confirm);
        var recovery = await confirm.Content.ReadAsStringAsync();
        Assert.True(recovery.Contains("shown-once", StringComparison.Ordinal));
        Assert.False((await client.GetStringAsync(Page)).Contains("shown-once", StringComparison.Ordinal));
        await CheckReturnAsync(client, recovery);
    }

    internal static async Task CheckReturnAsync(HttpClient client, string page)
    {
        using var finish = await PostAsync(client, Page + "?handler=Continue", page, []);
        Assert.Equal(HttpStatusCode.Redirect, finish.StatusCode);
        var uri = finish.Headers.Location!;
        Assert.Equal("https://messages.sankrav.test:5187/join", uri.GetLeftPart(UriPartial.Path));
        Assert.True(uri.Fragment.Length > 40);
        Assert.Empty(uri.Query);
        AssertRegisteredReturnOrigin(finish);
    }

    private static void AssertRegisteredReturnOrigin(HttpResponseMessage page)
    {
        var policy = page.Headers.GetValues("Content-Security-Policy").Single();
        var directive = policy.Split(';', StringSplitOptions.TrimEntries)
            .Single(value => value.StartsWith("form-action ", StringComparison.Ordinal));
        Assert.Equal("form-action 'self' https://messages.sankrav.test:5187", directive);
    }

    private async Task<(string Link, string Code)> InviteAsync()
    {
        var offer = new InvitationReference(Guid.NewGuid(), 1, "local:Simulated:");
        var input = new RegisterInvitation(offer, Email, _clock.GetUtcNow().AddHours(12), "join");
        Assert.NotNull(await Invitations.RegisterAsync(Product, Client, input, default));
        var payload = await ScalarAsync<byte[]>(
            "SELECT payload FROM account_delivery WHERE id IN (SELECT mail_id FROM identity_invitation)");
        var message = Secrets.Open(payload);
        Assert.Equal(Email, message.Recipient);
        return (message.Body.Split("/Account/Invitation#")[1][..80], message.Body.Split("Invitation code: ")[1][..8]);
    }

    internal static async Task<string> OpenAsync(HttpClient client, string ticket)
    {
        var landing = await client.GetStringAsync(Page);
        using var start = await PostAsync(client, Page + "?handler=Open", landing, new() { ["ticket"] = ticket });
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        return await client.GetStringAsync(start.Headers.Location);
    }

    internal static Dictionary<string, string> Input(string code, string password) => new()
    {
        ["name"] = "Ravi",
        ["language"] = "en-IN",
        ["accepted"] = "true",
        ["password"] = password,
        ["code"] = code,
    };

    internal static async Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        string path,
        string html,
        Dictionary<string, string> fields)
    {
        const string verification = "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"";
        fields["__RequestVerificationToken"] = html.Split(verification)[1].Split('"')[0];
        const string marker = "name=\"correlation\" value=\"";
        if (html.Contains(marker, StringComparison.Ordinal) && !fields.ContainsKey("ticket"))
        {
            fields["correlation"] = html.Split(marker)[1].Split('"')[0];
        }
        using var content = new FormUrlEncodedContent(fields);
        return await client.PostAsync(path, content);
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
