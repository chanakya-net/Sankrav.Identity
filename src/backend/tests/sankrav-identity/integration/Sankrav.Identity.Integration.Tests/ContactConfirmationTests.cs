using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Infrastructure.Accounts;
using static Sankrav.Identity.Integration.Tests.PortalMfaAndSecurityIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ContactConfirmationTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Password = "synthetic portal mfa phrase";
    private const string Phone = "+12025550151";
    private const string Email = "added.contact@sankrav.test";
    private readonly string _directory = Directory.CreateTempSubdirectory().FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PhoneOnlyPerson_CanConfirmAnAddedEmail(bool resend)
    {
        await using var sut = await CreateSutAsync();
        await sut.SignInByPhoneAsync(Phone);

        var page = await sut.AddContactAsync(Email);
        if (resend)
        {
            sut.Clock.Advance(65);
            page = await sut.FollowAsync(await sut.PostAsync("/Account/Verify?handler=Resend", page, "id", "purpose", "mode"));
        }

        var confirmed = await sut.ConfirmAsync(page);

        Assert.Equal(HttpStatusCode.Redirect, confirmed.StatusCode);
        Assert.StartsWith("/Account/PersonalDetails", confirmed.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.Equal("verified", await sut.ContactStateAsync(Email));
        Assert.Equal("verified", await sut.ContactStateAsync(Phone));
    }

    [Fact]
    public async Task PersonWhoJustTurnedOnTwoStepSignIn_CanConfirmContactsBeforeAndAfterStepUp()
    {
        await using var sut = await CreateSutAsync();
        await EnrollUserAsync(sut.App, sut.Database, "two.step@sankrav.test", "Two Step");
        await SignInViaPortalAsync(sut.Browser, "two.step@sankrav.test", Password);
        var key = await sut.TurnOnTwoStepAsync();

        // Stored methods have no guaranteed order after two-step sign-in is added to the session.
        await sut.ReorderSessionMethodsAsync("mfa", "password", "totp");
        var confirmed = await sut.ConfirmAsync(await sut.AddContactAsync(Phone));
        Assert.Equal(HttpStatusCode.Redirect, confirmed.StatusCode);

        sut.Clock.Advance(360);
        await sut.StepUpWithTotpAsync(key);
        Assert.Contains("password", await sut.SessionMethodsAsync());
        confirmed = await sut.ConfirmAsync(await sut.AddContactAsync(Email));

        Assert.Equal(HttpStatusCode.Redirect, confirmed.StatusCode);
        Assert.Equal("verified", await sut.ContactStateAsync(Email));
    }

    [Fact]
    public async Task ConfirmationAfterTheSignInIsNoLongerRecent_IsRefused()
    {
        await using var sut = await CreateSutAsync();
        await sut.SignInByPhoneAsync(Phone);
        sut.Clock.Advance(200);
        var page = await sut.AddContactAsync(Email);

        sut.Clock.Advance(150);
        var refused = await sut.ConfirmAsync(page);

        Assert.Equal(HttpStatusCode.OK, refused.StatusCode);
        Assert.Equal("pending", await sut.ContactStateAsync(Email));
    }

    private async Task<Sut> CreateSutAsync()
    {
        var secretsPath = Path.Combine(_directory, $"{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        return new Sut(db, secretsPath);
    }

    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(int seconds) => _now = _now.AddSeconds(seconds);
    }

    private sealed class Sut : IAsyncDisposable
    {
        private readonly IdentityHostFactory _root;

        internal Sut(ProvisionedDatabase db, string secretsPath)
        {
            Database = db.HostRuntimeConnectionString;
            _root = new IdentityHostFactory(Database, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
            App = _root.WithWebHostBuilder(b =>
            {
                b.UseSetting("Accounts:SmsEnabled", "true");
                b.UseSetting("Delivery:AllowedSmsPrefixes:1", "+120255501");
                b.ConfigureServices(s => s.AddSingleton<TimeProvider>(Clock));
            });
            Browser = OidcProtocolIntegrationTests.CreateBrowserClient(App);
        }

        internal WebApplicationFactory<Host.Program> App { get; }
        internal Clock Clock { get; } = new();
        internal string Database { get; }
        internal HttpClient Browser { get; }
        private AccountSecrets Secrets => App.Services.GetRequiredService<AccountSecrets>();

        public async ValueTask DisposeAsync()
        {
            Browser.Dispose();
            await App.DisposeAsync();
            await _root.DisposeAsync();
        }

        internal async Task SignInByPhoneAsync(string phone)
        {
            using (var scope = App.Services.CreateScope())
            {
                var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
                var origin = new RequestOrigin("portal", "phone-enrollment");
                var profile = new Registration("Phone Only", "en-IN", true);
                var id = (await accounts.RequestAsync(new ProofRequest(ProofPurpose.Phone, phone, origin, profile), default)).Value;
                var proof = new Proof(id, ProofPurpose.Phone, await ReadChallengeCodeAsync(Database, Secrets, id));
                Assert.False((await accounts.VerifyAsync(proof, origin, default)).IsError);
            }

            Clock.Advance(65);
            var signIn = await ReadAsync("/Account/SignIn");
            var page = await FollowAsync(await SendAsync("/Account/SignIn?handler=Code", signIn, new() { ["phone"] = phone }));
            Assert.Equal(HttpStatusCode.Redirect, (await ConfirmAsync(page)).StatusCode);
        }

        internal async Task<string> AddContactAsync(string destination) => await FollowAsync(await SendAsync(
            "/Account/PersonalDetails?handler=AddContact",
            await ReadAsync("/Account/PersonalDetails"),
            new() { ["destination"] = destination }));

        internal async Task<HttpResponseMessage> ConfirmAsync(string page)
        {
            var id = Guid.Parse(ExtractInputValue(page, "id"));
            return await SendAsync("/Account/Verify", page, new()
            {
                ["id"] = id.ToString(),
                ["purpose"] = ExtractInputValue(page, "purpose"),
                ["mode"] = ExtractInputValue(page, "mode"),
                ["value"] = await ReadChallengeCodeAsync(Database, Secrets, id),
            });
        }

        internal async Task<string> TurnOnTwoStepAsync()
        {
            var begin = await SendAsync("/Account/Security?handler=BeginMfa", await ReadAsync("/Account/Security"), []);
            var page = await begin.Content.ReadAsStringAsync();
            var key = ExtractSetupKey(page);
            var confirmed = await SendAsync("/Account/Security?handler=ConfirmMfa", page, new()
            {
                ["enrollmentToken"] = ExtractInputValue(page, "enrollmentToken"),
                ["code"] = GenerateTotp(key, Clock.GetUtcNow()),
            });
            Assert.Equal(10, ExtractRecoveryCodes(await confirmed.Content.ReadAsStringAsync()).Length);
            return key;
        }

        internal async Task StepUpWithTotpAsync(string key)
        {
            var stale = await SendAsync(
                "/Account/PersonalDetails?handler=AddContact",
                await ReadAsync("/Account/PersonalDetails"),
                new() { ["destination"] = Email });
            Assert.StartsWith("/Account/VerifyAdditional", stale.Headers.Location?.OriginalString, StringComparison.Ordinal);
            var page = await FollowAsync(stale);
            var done = await SendAsync("/Account/VerifyAdditional?handler=Totp", page, new()
            {
                ["mode"] = "stepup",
                ["target"] = ExtractInputValue(page, "target"),
                ["code"] = GenerateTotp(key, Clock.GetUtcNow()),
            });
            Assert.StartsWith("/Account/PersonalDetails", done.Headers.Location?.OriginalString, StringComparison.Ordinal);
        }

        internal Task<HttpResponseMessage> PostAsync(string path, string page, params string[] hidden) =>
            SendAsync(path, page, hidden.ToDictionary(name => name, name => ExtractInputValue(page, name)));

        internal async Task<string> FollowAsync(HttpResponseMessage response)
        {
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            return await ReadAsync(response.Headers.Location!.OriginalString);
        }

        internal Task<string?> ContactStateAsync(string address) =>
            ScalarAsync<string>("SELECT state FROM public.account_contact WHERE original=$1", address);

        internal async Task<string[]> SessionMethodsAsync() =>
            await ScalarAsync<string[]>("SELECT amr FROM public.identity_provider_sessions WHERE revoked_at_utc IS NULL") ?? [];

        internal async Task ReorderSessionMethodsAsync(params string[] methods) =>
            _ = await ScalarAsync<object>("UPDATE public.identity_provider_sessions SET amr=$1 WHERE revoked_at_utc IS NULL", [methods]);

        private async Task<string> ReadAsync(string path)
        {
            var response = await Browser.GetAsync(path);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await response.Content.ReadAsStringAsync();
        }

        private async Task<HttpResponseMessage> SendAsync(string path, string page, Dictionary<string, string> fields)
        {
            fields["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(page);
            using var form = new FormUrlEncodedContent(fields);
            return await Browser.PostAsync(path, form);
        }

        private async Task<T?> ScalarAsync<T>(string sql, params object[] values) where T : class
        {
            await using var connection = new NpgsqlConnection(Database);
            await connection.OpenAsync();
            await using var cmd = new NpgsqlCommand(sql, connection);
            foreach (var value in values)
            {
                cmd.Parameters.Add(new NpgsqlParameter { Value = value });
            }

            return await cmd.ExecuteScalarAsync() as T;
        }
    }
}
