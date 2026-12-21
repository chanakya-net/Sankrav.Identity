using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RegistrationInvitationLimitTests(SharedPostgresFixture fixture)
{
    private const string Retail = "retail-web-local";
    private const string Route = "applications/invitation-limit";

    [Fact]
    public async Task ScopedOperatorChangesLimitOnceWithoutDisablingClientOrPublishingDraft()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await app.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['retail']");
        using var browser = app.Browser();
        await OperatorAdminTests.StartAsync(browser);
        await OperatorAdminTests.LoginAsync(browser, app.Credentials());
        var before = await RetailAsync(browser);
        Assert.Equal(7, before.GetProperty("invitationDays").GetInt32());
        var change = new InvitationLimitChange(Guid.NewGuid(), Retail, before.GetProperty("version").GetString()!, 14, "Longer window");
        foreach (var days in new[] { -1, 0, 31 })
        {
            var result = await browser.PostAsJsonAsync(Route, change with { InvitationDays = days });
            Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        }
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsJsonAsync(Route, change with { Reason = " " })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync(Route, change)).StatusCode);
        await OperatorAdminTests.ProveAsync(app, browser, "applications.manage", change.OperationId, change.Intent);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync(Route, change with { InvitationDays = 8 })).StatusCode);
        (await browser.PostAsJsonAsync(Route, change)).EnsureSuccessStatusCode();
        (await browser.PostAsJsonAsync(Route, change)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync(Route, change with { InvitationDays = 8 })).StatusCode);
        var after = await RetailAsync(browser);
        Assert.Equal(14, after.GetProperty("invitationDays").GetInt32());
        Assert.Equal("Enabled", after.GetProperty("status").GetString());
        var same = change with { OperationId = Guid.NewGuid(), Version = after.GetProperty("version").GetString()! };
        await OperatorAdminTests.ProveAsync(app, browser, "applications.manage", same.OperationId, same.Intent);
        var unchanged = await browser.PostAsJsonAsync(Route, same);
        Assert.Equal(HttpStatusCode.BadRequest, unchanged.StatusCode);
        Assert.Contains("invitation_limit_unchanged", await unchanged.Content.ReadAsStringAsync());
        var entry = Assert.Single(after.GetProperty("invitationHistory").EnumerateArray());
        Assert.Contains("operator · 7 → 14 · Longer window", entry.GetString());
        await using var connection = new NpgsqlConnection(app.Owner);
        await connection.OpenAsync();
        await using var audit = connection.CreateCommand();
        audit.CommandText = """
            SELECT count(*) FROM admin.audit WHERE operator_name='operator' AND action='applications.invitation-limit'
              AND detail='retail-web-local 7 -> 14 days Longer window'
            """;
        Assert.Equal(1L, await audit.ExecuteScalarAsync());
    }

    [Theory]
    [InlineData("garage", true)]
    [InlineData("retail", false)]
    public async Task ScopeAndManageGrantBothRequired(string scope, bool manage)
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await app.SqlAsync($"UPDATE admin.operator_account SET product_scopes=ARRAY['{scope}']");
        using var browser = app.Browser();
        await OperatorAdminTests.StartAsync(browser);
        await OperatorAdminTests.LoginAsync(browser, app.Credentials());
        var change = new InvitationLimitChange(Guid.NewGuid(), Retail, "1", 14, "Longer window");
        await OperatorAdminTests.ProveAsync(app, browser, "applications.manage", change.OperationId, change.Intent);
        if (!manage)
        {
            // Revoke after proof so a missing step-up cannot explain the refusal.
            await app.SqlAsync("UPDATE admin.operator_account SET grants=ARRAY['applications.read']");
        }
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync(Route, change)).StatusCode);
        await using var connection = new NpgsqlConnection(app.Owner);
        await connection.OpenAsync();
        await using var check = connection.CreateCommand();
        check.CommandText = """
            SELECT invitation_days = 7
              AND NOT EXISTS(SELECT FROM admin.audit WHERE action='applications.invitation-limit')
              AND NOT EXISTS(SELECT FROM admin.invitation_limit_history)
            FROM identity_client_registrations WHERE client_id='retail-web-local'
            """;
        Assert.Equal(true, await check.ExecuteScalarAsync());
    }

    private static async Task<JsonElement> RetailAsync(HttpClient browser)
    {
        var list = await browser.GetFromJsonAsync<JsonElement>("applications");
        var row = Assert.Single(list.GetProperty("items").EnumerateArray());
        Assert.Equal(Retail, row.GetProperty("id").GetString());
        return row;
    }

    [Fact]
    public async Task ReseedingKeepsOverridesForBothManagementAuthorities()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var options = new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(db.DeployerConnectionString).Options;
        await using var ctx = new IdentityDbContext(options);
        await ctx.Database.ExecuteSqlRawAsync("""
            UPDATE identity_client_registrations SET invitation_days=14 WHERE client_id='retail-web-local';
            UPDATE identity_client_registrations SET invitation_days=3,management_authority='managed' WHERE client_id='garage-web-local';
            """);
        var seed = new ClientRegistrySeeder(ctx, TimeProvider.System);
        var result = await seed.SeedEnvironmentAsync("local", "system:test", default);
        Assert.False(result.IsError);
        var limits = await ctx.ClientRegistrations.ToDictionaryAsync(c => c.ClientId, c => c.InvitationDays);
        Assert.Equal(14, limits[Retail]);
        Assert.Equal(3, limits["garage-web-local"]);
        Assert.Equal(1, limits["stub-web"]);
        Assert.Single(limits.Keys, key => key.StartsWith("retail-", StringComparison.Ordinal));
    }

    [Fact]
    public async Task NewOffersUseLiveLimitsWhileIdenticalRetriesKeepTheirExpiry()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(directory.FullName, "host.json");
            var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: path);
            await using var host = new IdentityHostFactory(db.HostRuntimeConnectionString, path, db.LatestMigrationId,
                new QueryCountInterceptor());
            await using var app = await new OperatorAdminTests(fixture).CreateSutAsync(database: db);
            await app.SqlAsync("UPDATE admin.operator_account SET product_scopes=ARRAY['retail']");
            using var browser = app.Browser();
            await OperatorAdminTests.StartAsync(browser);
            await OperatorAdminTests.LoginAsync(browser, app.Credentials());
            await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
            await connection.OpenAsync();
            await using var cmd = connection.CreateCommand();
            using var client = await CreateSutAsync(host, Retail);
            using var stub = await CreateSutAsync(host, "stub-web");
            Assert.Equal(HttpStatusCode.Conflict, (await RegisterAsync(stub, Offer(2))).StatusCode);
            (await RegisterAsync(stub, Offer(1))).EnsureSuccessStatusCode();
            Assert.Equal(HttpStatusCode.Conflict, (await RegisterAsync(client, Offer(8))).StatusCode);
            var first = Offer(7);
            (await RegisterAsync(client, first)).EnsureSuccessStatusCode();
            await SetDaysAsync(app, browser, 3);
            (await RegisterAsync(client, first)).EnsureSuccessStatusCode();
            Assert.Equal(HttpStatusCode.Conflict, (await RegisterAsync(client, Offer(5))).StatusCode);
            await SetDaysAsync(app, browser, 14);
            (await RegisterAsync(client, Offer(10))).EnsureSuccessStatusCode();
            var delayed = Offer(13);
            var cancel = await client.PostAsJsonAsync("/api/v1/invitations/cancel-offer", delayed.Offer,
                ContractJson.Default.InvitationReference);
            cancel.EnsureSuccessStatusCode();
            var response = await RegisterAsync(client, delayed);
            Assert.Equal("Cancelled", (await response.Content.ReadFromJsonAsync(ContractJson.Default.InvitationStatus))!.Delivery);
            cmd.CommandText = "SELECT expires>now()+interval '30 days' FROM identity_invitation_cancellation";
            Assert.Equal(true, await cmd.ExecuteScalarAsync());
        }
        finally
        {
            directory.Delete(true);
        }
    }

    private static async Task SetDaysAsync(OperatorAdminTests.OperatorHost app, HttpClient browser, int days)
    {
        var row = await RetailAsync(browser);
        var change = new InvitationLimitChange(Guid.NewGuid(), Retail, row.GetProperty("version").GetString()!, days, "Window change");
        await OperatorAdminTests.ProveAsync(app, browser, "applications.manage", change.OperationId, change.Intent);
        (await browser.PostAsJsonAsync(Route, change)).EnsureSuccessStatusCode();
    }

    private static RegisterInvitation Offer(int days) => new(
        new(Guid.NewGuid(), 1, "shop"), $"{Guid.NewGuid():N}@sankrav.test", DateTimeOffset.UtcNow.AddDays(days), "join");

    private static Task<HttpResponseMessage> RegisterAsync(HttpClient client, RegisterInvitation offer) =>
        client.PostAsJsonAsync("/api/v1/invitations/register", offer, ContractJson.Default.RegisterInvitation);

    private static async Task<HttpClient> CreateSutAsync(IdentityHostFactory host, string registration)
    {
        var store = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var secret = await store.GetCredentialAsync(ServiceCredentialPurpose.ProductInvitation, registration, default);
        var client = host.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret.Value);
        client.DefaultRequestHeaders.Add("X-Sankrav-Client", registration);
        return client;
    }
}
