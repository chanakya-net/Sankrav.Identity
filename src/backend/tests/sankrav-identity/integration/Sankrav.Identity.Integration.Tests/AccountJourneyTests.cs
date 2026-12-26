using Microsoft.Extensions.Options;
using Sankrav.Identity.Infrastructure.Delivery;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class AccountJourneyTests(SharedPostgresFixture fixture) : IAsyncLifetime
{
    private static readonly RequestOrigin Origin = new("portal", "test-network");
    private static readonly Registration Profile = new("Customer", "en", true);
    private const string Email = "Name+tag@sankrav.test";
    private const string Phone = "+12025550123";
    private const string Password = "synthetic test phrase";
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;
    private readonly AccountClock _clock = new();
    private ProvisionedDatabase _db = null!;
    private WebApplicationFactory<Host.Program> _factory = null!;
    private IdentityHostFactory _root = null!;
    private IServiceScope _scope = null!;
    private IAccountOperations Accounts => _scope.ServiceProvider.GetRequiredService<IAccountOperations>();
    private AccountSecrets Secrets => _scope.ServiceProvider.GetRequiredService<AccountSecrets>();
    private string SecretPath => Path.Combine(_temp, "host.json");

    public async ValueTask InitializeAsync()
    {
        _db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: SecretPath);
        _factory = CreateSut();
        _scope = _factory.Services.CreateScope();
    }

    private WebApplicationFactory<Host.Program> CreateSut()
    {
        _root = new IdentityHostFactory(_db.HostRuntimeConnectionString, SecretPath, _db.LatestMigrationId, new QueryCountInterceptor());
        return _root.WithWebHostBuilder(builder =>
            {
                builder.UseSetting("Accounts:SmsEnabled", "true");
                builder.UseSetting("Delivery:AllowedSmsPrefixes:1", "+120255501");
                builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(_clock));
            });
    }

    public async ValueTask DisposeAsync()
    {
        _scope?.Dispose();
        if (_factory is not null)
        {
            await _root.DisposeAsync();
        }

        Directory.Delete(_temp, true);
    }

    private async Task<object?> ScalarAsync(string sql, Guid id = default)
    {
        await using var connection = new NpgsqlConnection(_db.HostRuntimeConnectionString);
        await connection.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, connection);
        cmd.Parameters.AddWithValue("id", id);
        return await cmd.ExecuteScalarAsync();
    }

    private async Task<Proof> IssueAsync(ProofRequest request, bool link = false)
    {
        var result = await Accounts.RequestAsync(request, default);
        Assert.False(result.IsError, result.IsError ? result.FirstError.Code : null);
        var payload = await ScalarAsync("SELECT payload FROM account_delivery WHERE challenge=@id", result.Value);
        var body = Secrets.Open(Assert.IsType<byte[]>(payload)).Body;
        var value = link ? body.Split('.')[^1] : body.Split('\n')[0][^6..];
        return new Proof(result.Value, request.Purpose, value, request.Recent);
    }

    private static ProofRequest Enrollment() => new(ProofPurpose.Enrollment, Email, Origin, Profile, Password);

    private async Task<Authentication> EnrollAsync()
    {
        var proof = await IssueAsync(Enrollment());
        var result = await Accounts.VerifyAsync(proof, Origin, default);
        Assert.False(result.IsError);
        return result.Value;
    }

    [Fact]
    public async Task Email_SingleUseAndCaseFoldedSignIn()
    {
        var proof = await IssueAsync(Enrollment());
        var results = await Task.WhenAll(
            Accounts.VerifyAsync(proof, Origin, default),
            Accounts.VerifyAsync(proof, Origin, default));
        var verified = Assert.Single(results, r => !r.IsError).Value;
        Assert.Equal(2, verified.Revision);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM account_delivery"));
        var signIn = await Accounts.SignInAsync(Email.ToUpperInvariant(), Password, Origin, default);
        Assert.False(signIn.IsError);
        Assert.Equal(verified.Actor, signIn.Value.Actor);
        Assert.True((await Accounts.SignInAsync("Name@sankrav.test", Password, Origin, default)).IsError);
    }

    [Fact]
    public async Task Phone_AddEmailPasswordAndReplaceWithoutChangingSubject()
    {
        using var monitor = new CommandMonitor();
        var phone = await IssueAsync(new ProofRequest(ProofPurpose.Phone, Phone, Origin, Profile));
        monitor.Expect(3); // Includes one independent delivery read.
        var user = (await Accounts.VerifyAsync(phone, Origin, default)).Value;
        monitor.Expect(1);
        var email = await IssueAsync(new ProofRequest(ProofPurpose.Change, Email, Origin, Recent: user));
        monitor.Expect(2);
        var updated = (await Accounts.VerifyAsync(email, Origin, default)).Value;
        monitor.Expect(1);
        Assert.Equal(user.Actor, updated.Actor);
        Assert.True((await Accounts.SetPasswordAsync(user, Password, default)).IsError);
        monitor.Expect(1);
        _clock.Advance(70);
        var again = await IssueAsync(new ProofRequest(ProofPurpose.Phone, Phone, Origin));
        monitor.Expect(3);
        var recent = (await Accounts.VerifyAsync(again, Origin, default)).Value;
        monitor.Expect(1);
        Assert.False((await Accounts.SetPasswordAsync(recent, Password, default)).IsError);
        var login = (await Accounts.SignInAsync(Email, Password, Origin, default)).Value;
        Assert.Equal(user.Actor, login.Actor);
        const string replacement = "new@sankrav.test";
        var change = await IssueAsync(new ProofRequest(ProofPurpose.Change, replacement, Origin, Recent: login));
        Assert.False((await Accounts.SignInAsync(Email, Password, Origin, default)).IsError);
        Assert.False((await Accounts.VerifyAsync(change, Origin, default)).IsError);
        Assert.True((await Accounts.SignInAsync(Email, Password, Origin, default)).IsError);
        Assert.Equal(user.Actor, (await Accounts.SignInAsync(replacement, Password, Origin, default)).Value.Actor);
    }

    [Fact]
    public async Task Reset_RevokesPasswordAndPendingProof()
    {
        var user = await EnrollAsync();
        var login = (await Accounts.SignInAsync(Email, Password, Origin, default)).Value;
        var other = await IssueAsync(new ProofRequest(ProofPurpose.Change, Phone, Origin, Recent: login));
        _clock.Advance(61);
        var reset = await IssueAsync(new ProofRequest(ProofPurpose.Reset, Email, Origin), true);
        Assert.False((await Accounts.ResetAsync(reset, "different phrase", Origin, default)).IsError);
        Assert.True((await Accounts.ResetAsync(reset, "another phrase", Origin, default)).IsError);
        Assert.True((await Accounts.VerifyAsync(other, Origin, default)).IsError);
        Assert.True((await Accounts.SignInAsync(Email, Password, Origin, default)).IsError);
        var after = await Accounts.SignInAsync(Email, "different phrase", Origin, default);
        Assert.Equal(user.Revision + 1, after.Value.Revision);
    }

    [Fact]
    public async Task BrowserForms_RequireCsrfAndKeepLinkVerificationSeparateFromSignIn()
    {
        using var client = Browser();
        using var other = Browser();
        using var missing = await client.PostAsync("/Account/Create", null);
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, missing.StatusCode);
        var form = new Dictionary<string, string>
        {
            ["name"] = "Test",
            ["accepted"] = "true",
            ["destination"] = Email,
            ["language"] = "en",
            ["password"] = "password",
        };
        var rejected = await PostAsync(client, "Create", form);
        Assert.Contains("breach", rejected);
        form["password"] = Password;
        var verify = await PostAsync(client, "Create", form);
        Assert.Contains("Verification code", verify);
        var (id, link) = await ReadMessageAsync();
        var confirmation = new Dictionary<string, string>
        {
            ["id"] = id.ToString(),
            ["purpose"] = "Enrollment",
            ["value"] = link,
        };
        Assert.Contains("All set", await PostAsync(other, "Verify", confirmation));
        Assert.Contains("Start again", await PostAsync(other, "Verify", confirmation));
        Assert.DoesNotContain("You signed in", await client.GetStringAsync("/Account/SignIn?complete=true"));
        Assert.DoesNotContain("You signed in", await other.GetStringAsync("/Account/SignIn?complete=true"));
        var login = new Dictionary<string, string> { ["identifier"] = Email, ["password"] = "wrong" };
        Assert.Contains("Unable to sign in", await PostAsync(client, "SignIn", login));
        login["password"] = Password;
        Assert.Contains("You signed in", await PostAsync(client, "SignIn", login));
        _clock.Advance(65);
        Assert.Contains("Check your messages", await PostAsync(other, "SignIn?handler=Reset", form));
        var (reset, value) = await ReadMessageAsync();
        confirmation["id"] = reset.ToString();
        confirmation["purpose"] = "Reset";
        confirmation["password"] = "new synthetic password";
        confirmation["value"] = value;
        Assert.Contains("All set", await PostAsync(other, "Verify", confirmation));
        Assert.DoesNotContain("You signed in", await client.GetStringAsync("/Account/SignIn?complete=true"));
    }

    [Fact]
    public async Task PhonePage_CreatesAndReusesAccountWithSmsCode()
    {
        using var client = Browser();
        Assert.Contains("Phone with country", await client.GetStringAsync("/Account/Create?method=phone"));
        var form = new Dictionary<string, string>
        {
            ["name"] = "Phone",
            ["language"] = "en",
            ["destination"] = Phone,
            ["phone"] = "true",
            ["accepted"] = "true",
        };
        Assert.Contains("Verification code", await PostAsync(client, "Create", form));
        var (id, code) = await ReadMessageAsync();
        var data = new Dictionary<string, string> { ["purpose"] = "Phone", ["value"] = code, ["id"] = id.ToString() };
        Assert.Contains("You signed in", await PostAsync(client, "Verify", data));
        _clock.Advance(61);
        using var other = Browser();
        Assert.Contains("Verification code", await PostAsync(other, "SignIn?handler=Code", new() { ["phone"] = Phone }));
        Assert.Equal(1L, await ScalarAsync("SELECT count(*) FROM account_contact"));
    }

    [Fact]
    public async Task Create_ExplainsEmailRestrictionOnlyOnLocalEmailForm()
    {
        using var client = Browser();
        Assert.DoesNotContain("local-email-hint", await client.GetStringAsync("/Account/Create"));
        // Keep the per-test host's normal Wolverine startup and switch only the request-time environment.
        _factory.Services.GetRequiredService<IWebHostEnvironment>().EnvironmentName = "Local";
        Assert.Contains("@sankrav.test", await client.GetStringAsync("/Account/Create"));
        Assert.DoesNotContain("local-email-hint", await client.GetStringAsync("/Account/Create?method=phone"));
        var form = new Dictionary<string, string> { ["destination"] = "name@example.org", ["password"] = Password, ["name"] = "Test" };
        form["accepted"] = "true";
        var html = await PostAsync(client, "Create", form);
        Assert.Contains("Mailpit", html.Split("id=\"error-summary\"")[1].Split("</div>")[0]);
        Assert.DoesNotContain("name@example.org", html);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM account_delivery"));
    }

    private HttpClient Browser() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://accounts.sankrav.test"),
    });

    private async Task<(Guid Id, string Value)> ReadMessageAsync()
    {
        var id = Assert.IsType<Guid>(await ScalarAsync("SELECT challenge FROM account_delivery WHERE challenge IS NOT NULL"));
        var bytes = Assert.IsType<byte[]>(await ScalarAsync("SELECT payload FROM account_delivery WHERE challenge=@id", id));
        var body = Secrets.Open(bytes).Body;
        return (id, body.Contains('#') ? body.Split('.')[^1] : body[^6..]);
    }

    private static async Task<string> PostAsync(HttpClient client, string path, Dictionary<string, string> values)
    {
        var page = await client.GetStringAsync("/Account/" + path.Split('?')[0]);
        const string marker = "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"";
        values["__RequestVerificationToken"] = page.Split(marker)[1].Split('"')[0];
        using var content = new FormUrlEncodedContent(values);
        using var response = await client.PostAsync("/Account/" + path, content);
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task LimitsAcrossHosts_SupersedeExpiryAttemptBoundsAndCleanup()
    {
        await using var second = new IdentityHostFactory(
            _db.HostRuntimeConnectionString,
            SecretPath,
            _db.LatestMigrationId,
            new QueryCountInterceptor());
        using var scope = second.Services.CreateScope();
        var other = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var requests = await Task.WhenAll(Accounts.RequestAsync(Enrollment(), default), other.RequestAsync(Enrollment(), default));
        Assert.Single(requests, r => !r.IsError);
        Assert.Equal(1L, await ScalarAsync("SELECT count(*) FROM account_contact"));
        var (id, link) = await ReadMessageAsync();
        _clock.Advance(75);
        var secondCode = await IssueAsync(Enrollment());
        Assert.True((await Accounts.VerifyAsync(new Proof(id, ProofPurpose.Enrollment, link), Origin, default)).IsError);
        Assert.Null(await ScalarAsync("SELECT payload FROM account_delivery WHERE challenge=@id", id));
        for (var i = 0; i < 5; i++)
        {
            var invalid = secondCode with { Value = secondCode.Value == "000000" ? "111111" : "000000" };
            Assert.True((await Accounts.VerifyAsync(invalid, Origin, default)).IsError);
        }

        Assert.True((await Accounts.VerifyAsync(secondCode, Origin, default)).IsError);
        _clock.Advance(65);
        var expired = await IssueAsync(Enrollment());
        _clock.Advance(301);
        Assert.True((await Accounts.VerifyAsync(expired, Origin, default)).IsError);
        _clock.Advance(86401);
        using var cleanup = new AccountCleanup(_scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(), _clock);
        using var monitor = new CommandMonitor();
        await cleanup.SweepAsync(default);
        monitor.Expect(1);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM account_challenge"));
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM account_delivery"));
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM account_limit WHERE bucket<>'dispatch:sms'"));
    }

    [Fact]
    public async Task ProtectedRecoveryAndAccountHistory_CannotBeReversed()
    {
        var proof = await IssueAsync(Enrollment());
        var actor = Assert.IsType<Guid>(await ScalarAsync("SELECT actor FROM account_challenge WHERE id=@id", proof.Id));
        Assert.False((await Accounts.ProtectAsync(actor, default)).IsError);
        Assert.Equal(Errors.Account.Review, (await Accounts.VerifyAsync(proof, Origin, default)).FirstError);
        foreach (var sql in new[]
        {
            """UPDATE "AspNetUsers" SET "ProtectedRecovery"=false WHERE "Id"=@id""",
            """UPDATE "AspNetUsers" SET security_revision=security_revision-1 WHERE "Id"=@id""",
            """UPDATE "AspNetUsers" SET "SecurityStamp"='drift' WHERE "Id"=@id""",
            """DELETE FROM "AspNetUsers" WHERE "Id"=@id""",
            "DELETE FROM account_audit",
            "UPDATE account_event SET revision=1",
        })
        {
            await Assert.ThrowsAsync<PostgresException>(() => ScalarAsync(sql, actor));
        }
    }

    [Fact]
    public async Task Password_LockoutGrowsAndStatusIsGeneric()
    {
        var auth = await EnrollAsync();
        using var monitor = new CommandMonitor();
        for (var cycle = 1; cycle <= 2; cycle++)
        {
            for (var i = 0; i < 5; i++)
            {
                Assert.Equal(Errors.Account.Invalid, (await Accounts.SignInAsync(Email, "incorrect", Origin, default)).FirstError);
            }

            monitor.Expect(10);
            _clock.Advance(300 * cycle - 1);
            Assert.Equal(Errors.Account.Invalid, (await Accounts.SignInAsync(Email, Password, Origin, default)).FirstError);
            monitor.Expect(2);
            _clock.Advance(2);
            Assert.False((await Accounts.SignInAsync(Email, Password, Origin, default)).IsError);
            monitor.Expect(2);
        }

        foreach (var status in new[] { "disabled", "closed" })
        {
            await ScalarAsync($"""UPDATE "AspNetUsers" SET "Status"='{status}' WHERE "Id"=@id""", auth.Actor);
            monitor.Expect(1);
            Assert.Equal(Errors.Account.Invalid, (await Accounts.SignInAsync(Email, Password, Origin, default)).FirstError);
            monitor.Expect(2);
        }

        Assert.Equal(Errors.Account.Invalid, (await Accounts.SignInAsync("unknown@sankrav.test", Password, Origin, default)).FirstError);
    }

    [Fact]
    public async Task Quarantine_RequiresTwoVerifiedContactsAndBlocksBothAliases()
    {
        await EnrollAsync();
        var first = Assert.IsType<Guid>(await ScalarAsync("SELECT id FROM account_contact"));
        var review = _scope.ServiceProvider.GetRequiredService<ContactReview>();
        Assert.False(await review.QuarantineCollisionAsync(first, Guid.NewGuid(), default));
        var second = Assert.IsType<Guid>(await ScalarAsync("""
            INSERT INTO account_contact(id,actor,kind,original,normalized,state,verified_at,notice)
            SELECT gen_random_uuid(),'20000000-0000-0000-0000-000000000001',kind,original,lower(normalized),'verified',now(),notice
            FROM account_contact WHERE id=@id RETURNING id
            """, first));
        Assert.True(await review.QuarantineCollisionAsync(first, second, default));
        Assert.True((await Accounts.SignInAsync(Email, Password, Origin, default)).IsError);
        Assert.Equal(2L, await ScalarAsync("SELECT count(*) FROM account_audit WHERE outcome='quarantined'"));
    }

    [Fact]
    public async Task LimitsAndSmsSwitch_FailClosed()
    {
        await ScalarAsync("UPDATE identity_feature_switches SET enabled=false WHERE name='sms_delivery'");
        var request = new ProofRequest(ProofPurpose.Phone, Phone, Origin, Profile);
        Assert.True((await Accounts.RequestAsync(request, default)).IsError);
        await ScalarAsync("UPDATE identity_feature_switches SET enabled=true WHERE name='sms_delivery'");
        await ScalarAsync("UPDATE account_limit SET hits=100,until_at=until_at+interval '1 day' WHERE bucket='sms'");
        _clock.Advance(61);
        Assert.True((await Accounts.RequestAsync(request, default)).IsError);
        await using var deployer = new NpgsqlConnection(_db.DeployerConnectionString);
        await deployer.OpenAsync();
        await using var cmd = new NpgsqlCommand("REVOKE INSERT ON account_limit FROM identity_host_runtime", deployer);
        await cmd.ExecuteNonQueryAsync();
        Assert.Equal(Errors.Account.Unavailable, (await Accounts.RequestAsync(Enrollment(), default)).FirstError);
        Assert.Equal(Errors.Account.Unavailable, (await Accounts.SignInAsync(Email, Password, Origin, default)).FirstError);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM account_delivery"));
    }

    [Fact]
    public async Task PasswordAndEnrollment_BudgetIncludesRehashAndDenials()
    {
        using var monitor = new CommandMonitor();
        var proof = await IssueAsync(Enrollment());
        monitor.Expect(3); // Two commands and the test's independent read of the encrypted message.
        var verified = await Accounts.VerifyAsync(proof, Origin, default);
        monitor.Expect(1);
        var old = new Microsoft.AspNetCore.Identity.PasswordHasher<object>(
            Microsoft.Extensions.Options.Options.Create(new Microsoft.AspNetCore.Identity.PasswordHasherOptions { IterationCount = 1000 }));
        var legacy = old.HashPassword(new object(), Password);
        await using var connection = new NpgsqlConnection(_db.HostRuntimeConnectionString);
        await connection.OpenAsync();
        await using var arrange = new NpgsqlCommand("""UPDATE "AspNetUsers" SET "PasswordHash"=@hash WHERE "Id"=@id""", connection);
        arrange.Parameters.AddWithValue("hash", legacy);
        arrange.Parameters.AddWithValue("id", verified.Value.Actor);
        await arrange.ExecuteNonQueryAsync();
        monitor.Expect(1);
        Assert.False((await Accounts.SignInAsync(Email, Password, Origin, default)).IsError);
        monitor.Expect(2);
        Assert.NotEqual(legacy, await ScalarAsync("""SELECT "PasswordHash" FROM "AspNetUsers" WHERE "Id"=@id""", verified.Value.Actor));
        monitor.Expect(1);
        Assert.True((await Accounts.SignInAsync(Email, "wrong", Origin, default)).IsError);
        monitor.Expect(2);
        Assert.True((await Accounts.SignInAsync("unknown@sankrav.test", Password, Origin, default)).IsError);
        monitor.Expect(2);
        _clock.Advance(61);
        var request = await Accounts.RequestAsync(Enrollment(), default);
        Assert.False(request.IsError);
        monitor.Expect(2);
        Assert.Equal(1L, await ScalarAsync("SELECT count(*) FROM account_contact"));
        monitor.Expect(1);
        var auth = (await Accounts.SignInAsync(Email, Password, Origin, default)).Value;
        monitor.Expect(2);
        var change = await IssueAsync(new ProofRequest(ProofPurpose.Change, Phone, Origin, Recent: auth));
        monitor.Expect(2);
        Assert.False((await Accounts.VerifyAsync(change, Origin, default)).IsError);
        monitor.Expect(1);
        _clock.Advance(61);
        var reset = await IssueAsync(new ProofRequest(ProofPurpose.Reset, Email, Origin), true);
        monitor.Expect(3);
        Assert.False((await Accounts.ResetAsync(reset, "new secret passphrase", Origin, default)).IsError);
        monitor.Expect(2);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(10)]
    [InlineData(50)]
    public async Task Worker_BatchBoundedAndPoisonIsPurged(int size)
    {
        await using var connection = new NpgsqlConnection(_db.HostRuntimeConnectionString);
        await connection.OpenAsync();
        await using var insert = new NpgsqlCommand("""
            INSERT INTO account_delivery(id,actor,sms,payload,due,expires,attempts)
            SELECT gen_random_uuid(),gen_random_uuid(),false,@payload,@now,@expires,3 FROM generate_series(1,@size)
            """, connection);
        insert.Parameters.AddWithValue("size", size);
        insert.Parameters.AddWithValue("now", _clock.GetUtcNow());
        insert.Parameters.AddWithValue("expires", _clock.GetUtcNow().AddMinutes(5));
        insert.Parameters.AddWithValue("payload", size == 1 ? new byte[16] : Secrets.Seal(Email, "synthetic"));
        await insert.ExecuteNonQueryAsync();
        await using var worker = NpgsqlDataSource.Create(_db.WorkerRuntimeConnectionString);
        var services = _scope.ServiceProvider;
        var transport = services.GetRequiredService<DeliveryOutboxProcessor>();
        var processor = new AccountDelivery(
            worker,
            Secrets,
            transport,
            services.GetRequiredService<IOptions<DeliveryOptions>>(),
            services.GetRequiredService<IOptions<AccountOptions>>(),
            _clock);
        using var monitor = new CommandMonitor();
        Assert.Equal(size, await processor.ProcessPendingBatchAsync(size, default));
        monitor.Expect(2);
        Assert.Equal(0, await processor.ProcessPendingBatchAsync(size, default));
        monitor.Expect(1);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM account_delivery"));
    }

    [Fact]
    public async Task Worker_ReservesOnlyRemainingSmsAllowanceAcrossBatches()
    {
        await ScalarAsync("""
            UPDATE account_limit SET hits=99,until_at=now()+interval '1 hour' WHERE bucket='dispatch:sms';
            INSERT INTO account_delivery(id,actor,sms,payload,due,expires,attempts)
            SELECT gen_random_uuid(),gen_random_uuid(),true,'bad',now()-interval '1 minute',now()+interval '1 hour',3
            FROM generate_series(1,2)
            """);
        await using var worker = NpgsqlDataSource.Create(_db.WorkerRuntimeConnectionString);
        var services = _scope.ServiceProvider;
        var processor = new AccountDelivery(
            worker,
            Secrets,
            services.GetRequiredService<DeliveryOutboxProcessor>(),
            services.GetRequiredService<IOptions<DeliveryOptions>>(),
            services.GetRequiredService<IOptions<AccountOptions>>(),
            _clock);
        Assert.Equal(1, await processor.ProcessPendingBatchAsync(50, default));
        Assert.Equal(0, await processor.ProcessPendingBatchAsync(50, default));
        Assert.Equal(100, await ScalarAsync("SELECT hits FROM account_limit WHERE bucket='dispatch:sms'"));
        await using var forbidden = worker.CreateCommand("SELECT * FROM account_limit");
        await Assert.ThrowsAsync<PostgresException>(() => forbidden.ExecuteScalarAsync());
    }

    private sealed class AccountClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        internal void Advance(int seconds) => _now = _now.AddSeconds(seconds);
    }
}
