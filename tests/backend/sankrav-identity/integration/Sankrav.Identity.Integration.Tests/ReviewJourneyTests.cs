using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Infrastructure.Cases;
using static Sankrav.Identity.Integration.Tests.PortalMfaAndSecurityIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ReviewJourneyTests(SharedPostgresFixture fixture) : IDisposable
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
    public async Task ReviewRequiresAuthenticationAndWholeAccountSubmissionCanBeWithdrawnOnlyAtCurrentVersion()
    {
        var secretsPath = Path.Combine(_directory, "review.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: secretsPath);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/Account/Review")).StatusCode);
        var anonymous = await browser.GetStringAsync("/Account/SignIn");
        Assert.Equal(HttpStatusCode.Redirect, await SubmitAsync(browser, anonymous, "closure"));
        Assert.Equal(HttpStatusCode.Redirect, await WithdrawAsync(browser, anonymous, Guid.NewGuid(), 1));
        const string email = "review.user@sankrav.test";
        var actor = await EnrollUserAsync(host, db.HostRuntimeConnectionString, email, "Review User");
        await SignInViaPortalAsync(browser, email, "synthetic portal mfa phrase");
        var review = await browser.GetStringAsync("/Account/Review");
        Assert.Contains("Whole-account", review, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Conflict, await SubmitAsync(browser, review, "invalid"));
        Assert.Equal(HttpStatusCode.Redirect, await SubmitAsync(browser, review, "closure"));
        Assert.Equal(HttpStatusCode.Redirect, await SubmitAsync(browser, review, "lost_factor"));
        using var scope = host.Services.CreateScope();
        var cases = scope.ServiceProvider.GetRequiredService<CustomerCases>();
        var closure = (await cases.ReadAsync(actor, default)).Single(c => c.Kind == "closure");
        review = await browser.GetStringAsync("/Account/Review");
        Assert.Contains(closure.Id.ToString("D"), review, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Conflict, await WithdrawAsync(browser, review, closure.Id, closure.Version + 1));
        Assert.Equal(HttpStatusCode.Redirect, await WithdrawAsync(browser, review, closure.Id, closure.Version));
        Assert.Single(await cases.ReadAsync(actor, default));
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var expired = connection.CreateCommand();
        expired.CommandText = "UPDATE identity_provider_sessions SET auth_time_utc=now()-interval '6 minutes' WHERE actor=$1";
        expired.Parameters.AddWithValue(actor);
        await expired.ExecuteNonQueryAsync();
        Assert.Equal(HttpStatusCode.Redirect, await SubmitAsync(browser, review, "closure"));
        Assert.Single(await cases.ReadAsync(actor, default));
    }

    private static async Task<HttpStatusCode> SubmitAsync(HttpClient browser, string html, string kind)
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["kind"] = kind,
        });
        using var response = await browser.PostAsync("/Account/Review?handler=Submit", form);
        return response.StatusCode;
    }

    private static async Task<HttpStatusCode> WithdrawAsync(HttpClient browser, string html, Guid id, long version)
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = StubOidcClient.ExtractAntiforgeryToken(html),
            ["id"] = id.ToString("D"),
            ["version"] = version.ToString(System.Globalization.CultureInfo.InvariantCulture),
        });
        using var response = await browser.PostAsync("/Account/Review?handler=Withdraw", form);
        return response.StatusCode;
    }
}
