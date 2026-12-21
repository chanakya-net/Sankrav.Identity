using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Sankrav.Identity.Admin;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RolloutTests(SharedPostgresFixture fixture)
{
    [Theory]
    [InlineData("passkeys")]
    [InlineData("recovery_activation")]
    [InlineData("closure_processing")]
    [InlineData("mfa_customer_mandatory")]
    public async Task ProtectedChangesRequireEvidenceAndDifferentReviewer(string feature)
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        using var first = host.Browser();
        using var second = host.Browser();
        var proposer = host.Credentials();
        var reviewer = host.Credentials() with { Name = "reviewer" };
        await RegistryAdminPolicyTests.LoginAsync(first, proposer);
        await RegistryAdminPolicyTests.LoginAsync(second, reviewer);
        var row = await ReadAsync(first, feature);
        var change = new PlatformChange(Guid.NewGuid(), feature, "request-on", "Reviewed impact", row.GetProperty("version").GetString()!);
        Assert.Equal("request-on", row.GetProperty("actions")[0].GetString());
        Assert.Equal(HttpStatusCode.Conflict, await SendAsync(host, first, proposer, change with { Action = "enable" }));
        Assert.Equal(HttpStatusCode.Conflict, await SendAsync(host, first, proposer, change with { OperationId = Guid.NewGuid() }));
        change = change with { OperationId = Guid.NewGuid(), Replacement = "ready-test" };
        Assert.Equal(HttpStatusCode.OK, await SendAsync(host, first, proposer, change));
        (await first.PostAsJsonAsync("settings", change)).EnsureSuccessStatusCode();
        row = await ReadAsync(first, feature);
        Assert.Equal("cancel", row.GetProperty("actions")[0].GetString());
        var approve = new PlatformChange(Guid.NewGuid(), feature, "approve", "Independent review", change.OperationId.ToString("D"));
        Assert.Equal(HttpStatusCode.Conflict, await SendAsync(host, first, proposer, approve));
        row = await ReadAsync(second, feature);
        Assert.Equal("ready-test", row.GetProperty("rollout").GetProperty("evidence").GetString());
        Assert.Equal("approve", row.GetProperty("actions")[0].GetString());
        if (feature == "mfa_customer_mandatory")
        {
            await host.SqlAsync("UPDATE identity_feature_switches SET enabled=false WHERE name='mfa_enrollment_available'");
            Assert.Equal(HttpStatusCode.Conflict, await SendAsync(host, second, reviewer, approve with { OperationId = Guid.NewGuid() }));
            await host.SqlAsync("UPDATE identity_feature_switches SET enabled=true WHERE name='mfa_enrollment_available'");
        }
        Assert.Equal(HttpStatusCode.OK, await SendAsync(host, second, reviewer, approve));
        row = await ReadAsync(first, feature);
        Assert.Equal("On", row.GetProperty("status").GetString());
        var off = change with { OperationId = Guid.NewGuid(), Action = "request-off", Version = row.GetProperty("version").GetString()! };
        Assert.Equal(HttpStatusCode.OK, await SendAsync(host, first, proposer, off));
        var reject = approve with { OperationId = Guid.NewGuid(), Action = "reject", Version = off.OperationId.ToString("D") };
        Assert.Equal(HttpStatusCode.OK, await SendAsync(host, second, reviewer, reject));
        Assert.Equal("On", (await ReadAsync(second, feature)).GetProperty("status").GetString());
    }

    private static async Task<JsonElement> ReadAsync(HttpClient http, string name)
    {
        var body = await http.GetFromJsonAsync<JsonElement>("settings");
        return body.GetProperty("items").EnumerateArray().Single(r => r.GetProperty("id").GetString() == name);
    }

    private static async Task<HttpStatusCode> SendAsync(
        OperatorAdminTests.OperatorHost host, HttpClient client, Login login, PlatformChange change)
    {
        await RegistryAdminPolicyTests.ProveAsync(host, client, login, "settings.manage", change.OperationId,
            WorkspaceEndpoints.Intent("settings", change));
        return (await client.PostAsJsonAsync("settings", change)).StatusCode;
    }
}
