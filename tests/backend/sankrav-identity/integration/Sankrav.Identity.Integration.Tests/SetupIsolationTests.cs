using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Sankrav.Identity.Admin;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class SetupIsolationTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task ProductScopedManagerCannotBootstrapOrReadANewProduct()
    {
        await using var host = await CreateSutAsync();
        await host.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['inventory'] WHERE name='reviewer'");
        using var browser = host.Browser();
        using var restricted = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(browser, host.Credentials());
        await RegistryAdminPolicyTests.LoginAsync(restricted, host.Credentials() with { Name = "reviewer" });
        var start = new StartSetup(Guid.NewGuid(), true, "", "", null);
        Assert.Equal(HttpStatusCode.Forbidden, (await restricted.PostAsJsonAsync("application-setups", start)).StatusCode);
        (await browser.PostAsJsonAsync("application-setups", start)).EnsureSuccessStatusCode();
        var url = $"application-setups/{start.OperationId:D}";
        var fields = new SetupFields { Product = "inventory", ClientId = "inventory-web" };
        var change = new SaveSetup(Guid.NewGuid(), 1, 1, fields);
        (await browser.PatchAsJsonAsync(url, change)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.NotFound, (await restricted.GetAsync(url)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await restricted.PatchAsJsonAsync(url, change with { Version = 2 })).StatusCode);
        var list = await restricted.GetFromJsonAsync<JsonElement>("application-setups");
        Assert.Empty(list.GetProperty("items").EnumerateArray());
        Assert.Empty(list.GetProperty("directory").EnumerateArray());
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PatchAsJsonAsync(url, new
        {
            operationId = Guid.NewGuid(),
            version = 2,
            step = 1,
            fields = new { product = "inventory", environment = "production" }
        })).StatusCode);
    }

    [Fact]
    public async Task ParallelReservationsAreExclusiveAndDiscardReleasesTheName()
    {
        await using var host = await CreateSutAsync();
        using var first = host.Browser();
        using var second = host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(first, host.Credentials());
        await RegistryAdminPolicyTests.LoginAsync(second, host.Credentials() with { Name = "reviewer" });
        var a = new StartSetup(Guid.NewGuid(), true, "", "", null);
        var b = a with { OperationId = Guid.NewGuid() };
        (await first.PostAsJsonAsync("application-setups", a)).EnsureSuccessStatusCode();
        (await second.PostAsJsonAsync("application-setups", b)).EnsureSuccessStatusCode();
        var urls = new[] { "application-setups/" + a.OperationId, "application-setups/" + b.OperationId };
        var fields = new SetupFields { Product = "inventory", ClientId = "inventory-web" };
        var commands = new[] { new SaveSetup(Guid.NewGuid(), 1, 1, fields), new SaveSetup(Guid.NewGuid(), 1, 1, fields) };
        var responses = await Task.WhenAll(first.PatchAsJsonAsync(urls[0], commands[0]), second.PatchAsJsonAsync(urls[1], commands[1]));
        var winner = Array.FindIndex(responses, r => r.StatusCode == HttpStatusCode.OK);
        Assert.InRange(winner, 0, 1);
        var other = 1 - winner;
        Assert.Equal(HttpStatusCode.UnprocessableEntity, responses[other].StatusCode);
        var clients = new[] { first, second };
        var discard = new DiscardSetup(Guid.NewGuid(), 2);
        var endpoint = urls[winner] + "/discard";
        (await clients[winner].PostAsJsonAsync(endpoint, discard)).EnsureSuccessStatusCode();
        (await clients[winner].PostAsJsonAsync(endpoint, discard)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.NotFound, (await clients[winner].GetAsync(urls[winner])).StatusCode);
        (await clients[other].PatchAsJsonAsync(urls[other], commands[other])).EnsureSuccessStatusCode();
    }

    private Task<OperatorAdminTests.OperatorHost> CreateSutAsync() => new RegistryAdminPolicyTests(fixture).CreateSutAsync();
}
