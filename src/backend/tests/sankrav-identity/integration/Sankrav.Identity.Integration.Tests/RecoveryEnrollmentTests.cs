using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Cases;
using static Sankrav.Identity.Integration.Tests.PortalMfaAndSecurityIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RecoveryEnrollmentTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task ProvingNewAuthenticatorCompletesRecoveryAndRetiresTheRestrictedMarker()
    {
        var actor = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var secretsPath = Path.Combine(_directory, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: secretsPath);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await SeedRecoveryAsync(connection, actor);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var scope = host.Services.CreateScope();
        var cases = scope.ServiceProvider.GetRequiredService<CustomerCases>();
        var mfa = scope.ServiceProvider.GetRequiredService<IMfaOperations>();
        Assert.True(await cases.RequiresRecoveryEnrollmentAsync(actor, 2, default));
        Assert.False(await cases.RequiresRecoveryEnrollmentAsync(actor, 1, default));
        var enrollment = mfa.BeginEnrollment("synthetic", "Sankrav");
        var time = scope.ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow();
        var code = PortalMfaAndSecurityIntegrationTests.GenerateTotp(enrollment.SharedKeyBase32, time);
        var result = await mfa.ConfirmEnrollmentAsync(
            new ConfirmMfaEnrollmentRequest(actor, 2, enrollment.SharedKeyBase32, code, "Recovered authenticator"), default);
        Assert.False(result.IsError);
        Assert.NotEmpty(result.Value.RecoveryCodes);
        Assert.False(await cases.RequiresRecoveryEnrollmentAsync(actor, 2, default));
        await using var check = connection.CreateCommand();
        check.CommandText = """
            SELECT EXISTS(SELECT 1 FROM identity_cases c JOIN "AspNetUsers" u ON u."Id"=c.actor
              WHERE c.actor=$1 AND c.kind='lost_factor' AND c.state='closed' AND u.security_revision=3
                AND u."TwoFactorEnabled" AND NOT EXISTS(SELECT 1 FROM identity_mfa_recovery_requirements r WHERE r.actor=$1)
                AND EXISTS(SELECT 1 FROM account_factor f WHERE f.actor=$1 AND f.state='active'))
            """;
        check.Parameters.AddWithValue(actor);
        Assert.True((bool)(await check.ExecuteScalarAsync())!);
    }

    [Fact]
    public async Task PendingPrimaryProofCanRequestRecoveryAndOnlyApprovedMarkerPermitsReEnrollment()
    {
        var path = Path.Combine(_directory, "portal.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: path);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, path, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/Account/RecoveryEnrollment")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/Account/LostFactor")).StatusCode);
        var anonymous = await browser.GetStringAsync("/Account/SignIn");
        using (var denied = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(anonymous),
        }))
        {
            Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/LostFactor", denied)).StatusCode);
        }
        using (var denied = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(anonymous),
        }))
        {
            Assert.Equal(HttpStatusCode.Redirect,
                (await browser.PostAsync("/Account/RecoveryEnrollment?handler=Begin", denied)).StatusCode);
        }
        const string email = "recovered.user@sankrav.test";
        const string password = "synthetic portal mfa phrase";
        var actor = await EnrollUserAsync(host, db.HostRuntimeConnectionString, email, "Recovery User");
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE \"AspNetUsers\" SET \"TwoFactorEnabled\"=true WHERE \"Id\"=$1";
        cmd.Parameters.AddWithValue(actor);
        await cmd.ExecuteNonQueryAsync();
        await SignInViaPortalAsync(browser, email, password);
        var lost = await browser.GetStringAsync("/Account/LostFactor");
        using var submit = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(lost),
        });
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/Account/LostFactor", submit)).StatusCode);
        await MarkApprovedEnrollmentAsync(connection, actor);
        await SignInViaPortalAsync(browser, email, password);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/Account/Security")).StatusCode);
        var reroute = await browser.GetAsync("/Account/LostFactor");
        Assert.Equal(HttpStatusCode.Redirect, reroute.StatusCode);
        Assert.Contains("RecoveryEnrollment", reroute.Headers.Location?.OriginalString, StringComparison.Ordinal);
        var proof = await browser.GetStringAsync("/Account/VerifyAdditional");
        using var alreadyActivated = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(proof),
        });
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostAsync("/Account/LostFactor", alreadyActivated)).StatusCode);
        await VerifyEnrollmentBrowserAsync(host, browser);
    }

    private static async Task VerifyEnrollmentBrowserAsync(IdentityHostFactory host, HttpClient browser)
    {
        var form = await browser.GetStringAsync("/Account/RecoveryEnrollment");
        using var begin = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(form),
        });
        var beginHtml = await (await browser.PostAsync("/Account/RecoveryEnrollment?handler=Begin", begin)).Content.ReadAsStringAsync();
        Assert.Contains("copy-setup-key", beginHtml, StringComparison.Ordinal);
        Assert.Contains("otpauth://totp/", beginHtml, StringComparison.Ordinal);
        var token = ExtractInputValue(beginHtml, "enrollmentToken");
        var secret = ExtractSetupKey(beginHtml);
        var now = host.Services.GetRequiredService<TimeProvider>().GetUtcNow();
        using var invalid = await ConfirmAsync(browser, beginHtml, "tampered", "invalid");
        Assert.Equal(HttpStatusCode.Redirect, invalid.StatusCode);
        using var bad = await ConfirmAsync(browser, beginHtml, token, "invalid");
        Assert.Equal(HttpStatusCode.OK, bad.StatusCode);
        using var confirm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(beginHtml),
            ["enrollmentToken"] = token,
            ["code"] = GenerateTotp(secret, now),
        });
        var result = await browser.PostAsync("/Account/RecoveryEnrollment?handler=Confirm", confirm);
        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Contains("Recovery codes", await result.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/Account/Security")).StatusCode);
    }

    private static async Task<HttpResponseMessage> ConfirmAsync(HttpClient browser, string html, string token, string code)
    {
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["enrollmentToken"] = token,
            ["code"] = code,
        });
        return await browser.PostAsync("/Account/RecoveryEnrollment?handler=Confirm", content);
    }

    private static async Task MarkApprovedEnrollmentAsync(NpgsqlConnection connection, Guid actor)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH revised AS (
                UPDATE "AspNetUsers" SET security_revision=security_revision+1,"SecurityStamp"=gen_random_uuid()::text
                WHERE "Id"=$1 RETURNING "Id",security_revision
            ), reviewed AS (
                UPDATE identity_cases SET state='enrollment_required',version=version+1 WHERE actor=$1 AND kind='lost_factor'
                RETURNING id,actor
            )
            INSERT INTO identity_mfa_recovery_requirements(actor,case_id,security_revision,activated_at)
            SELECT c.actor,c.id,u.security_revision,now() FROM reviewed c JOIN revised u ON u."Id"=c.actor
            """;
        cmd.Parameters.AddWithValue(actor);
        Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
    }

    private static async Task SeedRecoveryAsync(NpgsqlConnection connection, Guid actor)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH subject AS (
                UPDATE "AspNetUsers" SET "TwoFactorEnabled"=true,security_revision=2,"SecurityStamp"=gen_random_uuid()::text
                WHERE "Id"=$1 RETURNING "Id"
            ), created AS (
                INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
                SELECT gen_random_uuid(),"Id",'lost_factor','enrollment_required',1,now(),now() FROM subject RETURNING id,actor
            )
            INSERT INTO identity_mfa_recovery_requirements(actor,case_id,security_revision,activated_at)
            SELECT actor,id,2,now() FROM created
            """;
        cmd.Parameters.AddWithValue(actor);
        await cmd.ExecuteNonQueryAsync();
    }
}
