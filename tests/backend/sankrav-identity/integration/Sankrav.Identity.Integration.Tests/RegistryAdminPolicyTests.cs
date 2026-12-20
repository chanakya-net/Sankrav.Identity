using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RegistryAdminPolicyTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task PolicyRequiresIndependentCurrentVersionApprovalAndReplayMatchesReason()
    {
        await using var host = await CreateSutAsync();
        using var proposer = host.Browser();
        using var reviewer = host.Browser();
        await LoginAsync(proposer, host.Credentials());
        await LoginAsync(reviewer, host.Credentials() with { Name = "reviewer" });
        var initial = await proposer.GetFromJsonAsync<JsonElement>("policies/effective");
        var baseGeneration = initial.GetProperty("generation").GetInt64();
        var draft = new SessionPolicyProposal(Guid.NewGuid(), baseGeneration, 4, "Test lifetime");
        Assert.Equal(HttpStatusCode.OK, (await proposer.PostAsJsonAsync("policy-drafts", draft)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await proposer.PostAsJsonAsync("policy-drafts", draft)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await proposer.PostAsJsonAsync("policy-drafts", draft with { MaxAgeHours = 6 })).StatusCode);
        var approval = new SessionPolicyDecision(Guid.NewGuid(), "Reviewed impact");
        var url = $"policy-drafts/{draft.OperationId:D}/decisions";
        Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.PostAsJsonAsync(url, approval)).StatusCode);
        await ProveAsync(host, proposer, host.Credentials(), "policies.approve",
            approval.OperationId, $"{draft.OperationId:D}|{approval.Reason}");
        Assert.Equal(HttpStatusCode.Conflict, (await proposer.PostAsJsonAsync(url, approval)).StatusCode);
        await ProveAsync(host, reviewer, host.Credentials() with { Name = "reviewer" }, "policies.approve",
            approval.OperationId, $"{draft.OperationId:D}|{approval.Reason}");
        Assert.Equal(HttpStatusCode.OK, (await reviewer.PostAsJsonAsync(url, approval)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await reviewer.PostAsJsonAsync(url, approval)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await reviewer.PostAsJsonAsync(url, approval with { Reason = "Changed intent" })).StatusCode);
        var effective = await proposer.GetFromJsonAsync<JsonElement>("policies/effective");
        Assert.Equal(4, effective.GetProperty("maxAgeHours").GetInt32());
        Assert.True(effective.GetProperty("generation").GetInt64() > baseGeneration);
        var stale = draft with { OperationId = Guid.NewGuid(), BaseGeneration = effective.GetProperty("generation").GetInt64() };
        Assert.Equal(HttpStatusCode.OK, (await proposer.PostAsJsonAsync("policy-drafts", stale)).StatusCode);
        await host.SqlAsync("UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='operator'");
        var staleApproval = approval with { OperationId = Guid.NewGuid() };
        await ProveAsync(host, reviewer, host.Credentials() with { Name = "reviewer" }, "policies.approve",
            staleApproval.OperationId, $"{stale.OperationId:D}|{staleApproval.Reason}");
        Assert.Equal(HttpStatusCode.Conflict,
            (await reviewer.PostAsJsonAsync($"policy-drafts/{stale.OperationId:D}/decisions", staleApproval)).StatusCode);
    }

    [Fact]
    public async Task RegistrationDraftRejectsUnreviewedDestinationAndRequiresIndependentApproval()
    {
        await using var host = await CreateSutAsync();
        using var app = host.WithWebHostBuilder(builder =>
        {
            const string prefix = "RegistrationDestinations:local:product:";
            builder.UseSetting(prefix + "Owner", "reviewed-owner");
            builder.UseSetting(prefix + "Origins:0", "https://product.test");
            builder.UseSetting(prefix + "CodeRedemptionReferences:0", "product-web");
            builder.UseSetting(prefix + "EventEndpoint", "https://product.test/events");
            builder.UseSetting(prefix + "BackchannelLogoutEndpoint", "https://product.test/backchannel");
        });
        var options = new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost/admin/v1/") };
        using var proposer = app.CreateClient(options);
        using var reviewer = app.CreateClient(options);
        await LoginAsync(proposer, host.Credentials());
        await LoginAsync(reviewer, host.Credentials() with { Name = "reviewer" });
        var candidate = new ClientRegistrationSpec(Guid.NewGuid().ToString("D"), "product-web", "product", "web",
            "local", "confidential", "Product", ["https://product.test/login"], ["https://product.test/logout"],
            "https://product.test/backchannel", "https://product.test/events", ["openid"], ["product-web"],
            "reviewed-owner", false, string.Empty);
        var draft = new RegistrationCandidate(Guid.NewGuid(), 0, candidate, "Reviewed candidate");
        var unsafeDraft = draft with { Registration = candidate with { RedirectUris = ["https://unreviewed.test/login"] } };
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await proposer.PostAsJsonAsync("registration-drafts", unsafeDraft)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await proposer.PostAsJsonAsync("registration-drafts", draft)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await proposer.PostAsJsonAsync("registration-drafts", draft)).StatusCode);
        var list = await proposer.GetFromJsonAsync<JsonElement>("registration-drafts");
        Assert.Single(list.GetProperty("items").EnumerateArray());
        var approval = new RegistrationReview(Guid.NewGuid(), "Reviewed destinations");
        var url = $"registration-drafts/{draft.OperationId:D}/approve";
        await ProveAsync(host, proposer, host.Credentials(), "applications.approve",
            approval.OperationId, $"{draft.OperationId:D}|{approval.Reason}");
        Assert.Equal(HttpStatusCode.Conflict, (await proposer.PostAsJsonAsync(url, approval)).StatusCode);
        await ProveAsync(host, reviewer, host.Credentials() with { Name = "reviewer" }, "applications.approve",
            approval.OperationId, $"{draft.OperationId:D}|{approval.Reason}");
        Assert.Equal(HttpStatusCode.OK, (await reviewer.PostAsJsonAsync(url, approval)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await reviewer.PostAsJsonAsync(url, approval)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await reviewer.PostAsJsonAsync(url, approval with { Reason = "Changed intent" })).StatusCode);
        var stale = draft with { OperationId = Guid.NewGuid() };
        Assert.Equal(HttpStatusCode.Created, (await proposer.PostAsJsonAsync("registration-drafts", stale)).StatusCode);
        await host.SqlAsync("UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='operator'");
        var staleApproval = approval with { OperationId = Guid.NewGuid() };
        await ProveAsync(host, reviewer, host.Credentials() with { Name = "reviewer" }, "applications.approve",
            staleApproval.OperationId, $"{stale.OperationId:D}|{staleApproval.Reason}");
        Assert.Equal(HttpStatusCode.Conflict,
            (await reviewer.PostAsJsonAsync($"registration-drafts/{stale.OperationId:D}/approve", staleApproval)).StatusCode);
    }

    [Fact]
    public async Task RegistrationHistoryShowsReviewedMetadataForRollback()
    {
        await using var host = await CreateSutAsync();
        await host.SqlAsync("""
            UPDATE public.identity_client_registrations SET management_authority='managed',active_revision=1
            WHERE client_id='stub-web';
            INSERT INTO public.identity_registration_revisions(client_id,revision,snapshot,recorded_by,recorded_at)
            SELECT client_id,active_revision,to_jsonb(r),'deployment-test',now()
            FROM public.identity_client_registrations r WHERE client_id='stub-web';
            """);
        using var browser = host.Browser();
        await LoginAsync(browser, host.Credentials());
        var revisions = await browser.GetFromJsonAsync<JsonElement>("applications/stub-web/revisions");
        var item = Assert.Single(revisions.GetProperty("items").EnumerateArray());
        Assert.Equal(1, item.GetProperty("activeRevision").GetInt64());
        Assert.Equal("stub-web", item.GetProperty("candidate").GetProperty("ClientId").GetString());
        Assert.DoesNotContain("ClientSecret", item.GetRawText(), StringComparison.Ordinal);
    }

    private async Task<OperatorAdminTests.OperatorHost> CreateSutAsync()
    {
        var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await host.SqlAsync("""
            UPDATE admin.operator_account SET grants=grants ||
                ARRAY['applications.approve','policies.read','policies.propose','policies.approve'] WHERE name='operator';
            WITH reviewer AS (
              INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
              SELECT gen_random_uuid(),'reviewer',gen_random_uuid(),'active',grants,product_scopes
              FROM admin.operator_account WHERE name='operator' RETURNING id
            )
            INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret)
            SELECT reviewer.id, f.password_hash, f.totp_secret FROM reviewer
            CROSS JOIN admin.operator_factor f JOIN admin.operator_account o ON o.id=f.operator_id WHERE o.name='operator';
            """);
        return host;
    }

    private static async Task LoginAsync(HttpClient browser, Login login)
    {
        await OperatorAdminTests.StartAsync(browser);
        await OperatorAdminTests.LoginAsync(browser, login);
    }

    private static async Task ProveAsync(
        OperatorAdminTests.OperatorHost host, HttpClient browser, Login login, string grant, Guid operation, string intent)
    {
        await host.SqlAsync("UPDATE admin.last_factor SET step=step-1");
        var response = await browser.PostAsJsonAsync("session/step-up",
            new StepUp(login.Password, host.Credentials().Code, grant, operation, intent));
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        OperatorAdminTests.SetToken(browser, body.GetProperty("csrf").GetString()!);
    }
}
