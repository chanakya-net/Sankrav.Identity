using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Sankrav.Identity.Admin;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ApplicationSetupLifecycleTests(SharedPostgresFixture fixture)
{
    private const string Path = "application-setups";
    private const string Issuer = "https://issuer.example.test";
    private static readonly SetupFields Fields = new()
    {
        Workload = "inventory-server",
        Product = "inventory",
        DisplayName = "Inventory",
        ClientId = "inventory-web",
        PublicOrigin = "https://inventory.example.test",
        Receiver = "https://internal.example.test",
        ExtraCallbacks = ["https://inventory.example.test/other"],
        Profile = true,
        Email = true,
        Invitations = true,
        InvitationDays = 7
    };

    [Fact]
    public async Task InvalidRequestsAndChangedOwnershipNeverFreezeOrApproveACandidate()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        var test = await CreateSutAsync(host);
        var browser = test.Proposer;
        var start = new StartSetup(Guid.NewGuid(), true, "", "", null);
        var wrongMode = start with { Product = "inventory" };
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsJsonAsync(Path, wrongMode)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.PostAsJsonAsync(Path, wrongMode with { NewProduct = false })).StatusCode);
        (await browser.PostAsJsonAsync(Path, start)).EnsureSuccessStatusCode();
        var url = $"{Path}/{start.OperationId:D}";
        var save = new SaveSetup(Guid.NewGuid(), 1, 6, Fields);
        var invalid = save with { Fields = Fields with { InvitationDays = 31 } };
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PatchAsJsonAsync(url, invalid)).StatusCode);
        invalid = save with { Fields = Fields with { ClientId = "stub-web" } };
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await browser.PatchAsJsonAsync(url, invalid)).StatusCode);
        (await browser.PatchAsJsonAsync(url, save)).EnsureSuccessStatusCode();
        var input = new SubmitSetup(Guid.NewGuid(), 2, test.Policy, "Reviewed workload");
        var submit = url + "/submit";
        Assert.Equal(HttpStatusCode.NotFound, (await test.Reviewer.PostAsJsonAsync(submit, input)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PostAsJsonAsync(submit, input with { Version = 1 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsJsonAsync(submit, input with { Reason = "x" })).StatusCode);
        var changed = input with { DestinationVersion = Guid.NewGuid() };
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await browser.PostAsJsonAsync(submit, changed)).StatusCode);
        (await browser.PostAsJsonAsync(submit, input)).EnsureSuccessStatusCode();
        (await browser.PostAsJsonAsync(submit, input)).EnsureSuccessStatusCode();
        var frozen = await test.ReadAsync(url);
        var decision = frozen.GetProperty("review").GetProperty("decision");
        var digest = decision.GetProperty("digest").GetString()!;
        Assert.Equal("inventory team", decision.GetProperty("owner").GetString());
        await test.Host.SqlAsync("UPDATE identity_workload_directory SET version=gen_random_uuid() WHERE workload='inventory-server'");
        Assert.True(decision.GetProperty("fresh").GetBoolean());
        var stale = (await test.ReadAsync(url)).GetProperty("review").GetProperty("decision");
        Assert.False(stale.GetProperty("fresh").GetBoolean());
        Assert.Equal("evidence", stale.GetProperty("evidence").GetString());
        var audit = (await test.ReadAsync("audit")).GetProperty("items").EnumerateArray().ToArray();
        Assert.Contains(audit, x => x.GetProperty("title").GetString() == "applications.save"
            && x.GetProperty("detail").GetString() == "Rejected");
        var request = new Review(input.OperationId, digest);
        await test.DecideAsync(request, "approve", HttpStatusCode.Conflict);
        await test.Host.SqlAsync($"UPDATE identity_application_setups SET fields='{{}}' WHERE id='{start.OperationId:D}'");
        Assert.Equal(HttpStatusCode.Conflict, (await browser.GetAsync(url)).StatusCode);
    }

    [Fact]
    public async Task ReturnCancelsPriorCandidateAndAnotherProductCannotInspectItsOperation()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        var test = await CreateSutAsync(host);
        var start = new StartSetup(Guid.NewGuid(), true, "", "", null);
        var url = $"{Path}/{start.OperationId:D}";
        (await test.Proposer.PostAsJsonAsync(Path, start)).EnsureSuccessStatusCode();
        var first = await test.SubmitAsync(url, Fields, 1);
        await test.DecideAsync(first, "approve");
        var operation = await test.DecideAsync(first, "verify", HttpStatusCode.Accepted);
        var operationUrl = $"application-operations/{operation:D}";
        var status = await test.ReadAsync(operationUrl);
        Assert.Equal("queued", status.GetProperty("status").GetString());
        Assert.Equal("verify", status.GetProperty("action").GetString());
        var detail = await test.ReadAsync(url);
        Assert.Single(detail.GetProperty("review").GetProperty("operations").EnumerateArray());
        await test.DecideAsync(first, "verify", HttpStatusCode.Conflict);
        await test.DecideAsync(first, "return");
        var editable = await test.ReadAsync(url);
        Assert.Equal(JsonValueKind.Null, editable.GetProperty("review").ValueKind);
        Assert.Equal("Review server ownership", editable.GetProperty("feedback").GetString());
        Assert.Equal(1, editable.GetProperty("step").GetInt32());
        await test.DecideAsync(first, "approve", HttpStatusCode.Conflict);
        var amended = Fields with { DisplayName = "Inventory 2" };
        var next = await test.SubmitAsync(url, amended, editable.GetProperty("version").GetInt64());
        Assert.NotEqual(first.Digest, next.Digest);
        await test.DecideAsync(next, "cancel", HttpStatusCode.Conflict);
        await test.DecideAsync(next, "cancel", HttpStatusCode.OK, true);
        Assert.Equal(HttpStatusCode.NotFound, (await test.Proposer.GetAsync(url)).StatusCode);
        await test.Host.SqlAsync("""
            UPDATE admin.operator_account SET product_scopes=ARRAY['other'],version=gen_random_uuid() WHERE name='reviewer';
            UPDATE admin.last_factor SET step=step-1 WHERE operator_name='reviewer';
            """);
        Assert.Equal(HttpStatusCode.Unauthorized, (await test.Reviewer.GetAsync(operationUrl)).StatusCode);
        using var scoped = test.Host.Browser();
        await RegistryAdminPolicyTests.LoginAsync(scoped, test.Host.Credentials() with { Name = "reviewer" });
        Assert.Equal(HttpStatusCode.NotFound, (await scoped.GetAsync(operationUrl)).StatusCode);
    }

    [Fact]
    public async Task RecoveryRequiresFreshEvidenceAndSeparateApprovalWithoutReleasingTheCurrentHold()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        var test = await CreateSutAsync(host);
        var first = new StartSetup(Guid.NewGuid(), true, "", "", null);
        (await test.Proposer.PostAsJsonAsync(Path, first)).EnsureSuccessStatusCode();
        var original = await test.SubmitAsync($"{Path}/{first.OperationId:D}", Fields, 1);
        await test.DecideAsync(original, "approve");
        await test.ArrangeHeldRegistrationAsync(original.Id);
        var edit = new StartSetup(Guid.NewGuid(), false, Fields.Product, Fields.ClientId, 1);
        var url = $"{Path}/{edit.OperationId:D}";
        (await test.Proposer.PostAsJsonAsync(Path, edit)).EnsureSuccessStatusCode();
        var collision = edit with { OperationId = Guid.NewGuid() };
        Assert.Equal(HttpStatusCode.Conflict, (await test.Proposer.PostAsJsonAsync(Path, collision)).StatusCode);
        var missing = edit with { OperationId = Guid.NewGuid(), SourceRevision = 9 };
        Assert.Equal(HttpStatusCode.NotFound, (await test.Proposer.PostAsJsonAsync(Path, missing)).StatusCode);
        var current = await test.ReadAsync(url);
        Assert.True(current.GetProperty("current").GetProperty("held").GetBoolean());
        Assert.Equal(1, current.GetProperty("baseRevision").GetInt64());
        var fields = current.GetProperty("fields");
        Assert.Equal(3, fields.GetProperty("invitationDays").GetInt32());
        Assert.Equal(Fields.ExtraCallbacks[0], fields.GetProperty("extraCallbacks")[0].GetString());
        var draft = await test.SubmitAsync(url, Fields with { InvitationDays = 3 }, 1);
        var index = await test.ReadAsync(Path);
        Assert.Equal(2, index.GetProperty("items").GetArrayLength());
        await test.DecideAsync(draft, "approve");
        await test.DecideAsync(draft, "recover", HttpStatusCode.Conflict);
        await test.Host.SqlAsync($"""
            UPDATE identity_registration_drafts SET state='published',evidence_expires=now()+interval '30 minutes'
            WHERE id='{draft.Id:D}';
            """);
        await test.DecideAsync(draft, "verify", HttpStatusCode.Conflict);
        await test.DecideAsync(draft, "recover");
        var ready = await test.ReadAsync(url);
        Assert.True(ready.GetProperty("current").GetProperty("held").GetBoolean());
        Assert.True(ready.GetProperty("review").GetProperty("decision").GetProperty("releaseAt").GetDateTime() > DateTime.UnixEpoch);
        await test.Host.SqlAsync($"UPDATE identity_registration_drafts SET approved_at=now()-interval '24 hours' WHERE id='{draft.Id:D}'");
        var expired = await test.ReadAsync(url);
        Assert.Equal("expired", expired.GetProperty("review").GetProperty("decision").GetProperty("state").GetString());
        await test.DecideAsync(draft, "activate", HttpStatusCode.Conflict);
        await host.SqlAsync("UPDATE identity_client_registrations SET invitation_days=5 WHERE client_id='inventory-web'");
        var changed = await test.ReadAsync(url);
        Assert.False(changed.GetProperty("review").GetProperty("decision").GetProperty("fresh").GetBoolean());
    }

    [Fact]
    public async Task RollbackOfOneClientPreservesCurrentProductReceiverConfirmationAndInvitationLimit()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        var test = await CreateSutAsync(host);
        var first = new StartSetup(Guid.NewGuid(), true, "", "", null);
        (await test.Proposer.PostAsJsonAsync(Path, first)).EnsureSuccessStatusCode();
        var original = await test.SubmitAsync($"{Path}/{first.OperationId:D}", Fields, 1);
        await test.ArrangeHeldRegistrationAsync(original.Id);
        await host.SqlAsync($"""
            UPDATE identity_products SET event_endpoint='https://new.example.test/moved',generation=2,event_confirmation=true
            WHERE product='inventory';
            UPDATE identity_client_registrations SET event_endpoint_uri='https://new.example.test/moved',active_revision=2
            WHERE product='inventory';
            INSERT INTO identity_registration_drafts
              (id,client_id,product,base_revision,candidate,proposer,reason,recorded_at,state,generation)
            SELECT gen_random_uuid(),client_id,product,1,candidate,proposer,reason,now(),'live',2
            FROM identity_registration_drafts WHERE id='{original.Id:D}';
            """);
        var rollback = new StartSetup(Guid.NewGuid(), false, Fields.Product, Fields.ClientId, 1);
        (await test.Proposer.PostAsJsonAsync(Path, rollback)).EnsureSuccessStatusCode();
        var setup = await test.ReadAsync($"{Path}/{rollback.OperationId:D}");
        var fields = setup.GetProperty("fields");
        Assert.Equal(2L, setup.GetProperty("baseRevision").GetInt64());
        Assert.Equal(3, fields.GetProperty("invitationDays").GetInt32());
        Assert.Equal("https://new.example.test", fields.GetProperty("receiver").GetString());
        Assert.Equal("/moved", fields.GetProperty("eventPath").GetString());
        Assert.True(fields.GetProperty("eventConfirmation").GetBoolean());
    }

    [Fact]
    public async Task SharedDestinationChangesRequireGlobalAuthorityAndUseLiveRoutesForNewEdits()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        var test = await CreateSutAsync(host);
        var first = new StartSetup(Guid.NewGuid(), true, "", "", null);
        (await test.Proposer.PostAsJsonAsync(Path, first)).EnsureSuccessStatusCode();
        var originalUrl = $"{Path}/{first.OperationId:D}";
        var original = await test.SubmitAsync(originalUrl, Fields, 1);
        await test.ArrangeHeldRegistrationAsync(original.Id);
        var sibling = new StartSetup(Guid.NewGuid(), false, Fields.Product, "", null);
        var siblingUrl = $"{Path}/{sibling.OperationId:D}";
        (await test.Proposer.PostAsJsonAsync(Path, sibling)).EnsureSuccessStatusCode();
        var change = Fields with { ClientId = "inventory-two", EventPath = "/new/events" };
        var proposal = await test.SubmitAsync(siblingUrl, change, 1);
        var pending = await test.ReadAsync(siblingUrl);
        Assert.True(pending.GetProperty("review").GetProperty("decision").GetProperty("fresh").GetBoolean());
        await host.SqlAsync("""
            UPDATE identity_products SET event_endpoint='https://internal.example.test/moved',generation=2 WHERE product='inventory';
            UPDATE identity_client_registrations SET event_endpoint_uri='https://internal.example.test/moved' WHERE product='inventory';
            """);
        var stale = await test.ReadAsync(siblingUrl);
        Assert.False(stale.GetProperty("review").GetProperty("decision").GetProperty("fresh").GetBoolean());
        await test.DecideAsync(proposal, "approve", HttpStatusCode.Conflict);
        var old = await test.ReadAsync(originalUrl);
        Assert.Equal(Fields.EventPath, old.GetProperty("fields").GetProperty("eventPath").GetString());
        Assert.Equal("/moved", old.GetProperty("prior").GetProperty("eventPath").GetString());
        var edit = new StartSetup(Guid.NewGuid(), false, Fields.Product, Fields.ClientId, 1);
        (await test.Proposer.PostAsJsonAsync(Path, edit)).EnsureSuccessStatusCode();
        var current = await test.ReadAsync($"{Path}/{edit.OperationId:D}");
        Assert.Equal("/moved", current.GetProperty("fields").GetProperty("eventPath").GetString());

        await host.SqlAsync("""
            UPDATE admin.operator_account SET product_scopes=ARRAY['inventory'],version=gen_random_uuid() WHERE name='reviewer';
            UPDATE admin.last_factor SET step=step-1 WHERE operator_name='reviewer';
            """);
        using var app = host.WithWebHostBuilder(builder => builder.UseSetting("IdentityPlatform:IssuerUri", Issuer));
        using var scoped = app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost/admin/v1/") });
        await RegistryAdminPolicyTests.LoginAsync(scoped, host.Credentials() with { Name = "reviewer" });
        var start = sibling with { OperationId = Guid.NewGuid() };
        (await scoped.PostAsJsonAsync(Path, start)).EnsureSuccessStatusCode();
        var url = $"{Path}/{start.OperationId:D}";
        var unauthorized = new SaveSetup(Guid.NewGuid(), 1, 6, change with { ClientId = "inventory-three" });
        (await scoped.PatchAsJsonAsync(url, unauthorized)).EnsureSuccessStatusCode();
        var submit = new SubmitSetup(Guid.NewGuid(), 2, test.Policy, "Unapproved change");
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await scoped.PostAsJsonAsync(url + "/submit", submit)).StatusCode);
    }

    [Fact]
    public void ValidationNamesTheFieldAndUsesTheExactApprovalBoundary()
    {
        var target = new Destination(Fields.Workload, "inventory team", [Fields.PublicOrigin], Fields.Receiver,
            Guid.NewGuid(), "ownership", DateTimeOffset.MaxValue);
        Assert.Equal("product", RegistrationDestinations.Validate(Fields with { Product = "admin" }, target));
        Assert.Equal("clientId", RegistrationDestinations.Validate(Fields with { ClientId = "" }, target));
        Assert.Equal("displayName", RegistrationDestinations.Validate(Fields with { DisplayName = " " }, target));
        Assert.Equal("eventPath", RegistrationDestinations.Validate(Fields with { EventPath = "/../private" }, target));
        Assert.Equal("backchannelPath", RegistrationDestinations.Validate(Fields with { BackchannelPath = Fields.EventPath }, target));
        Assert.Equal("extra", RegistrationDestinations.Validate(Fields with { ExtraCallbacks = ["relative"] }, target));
        var now = DateTimeOffset.UnixEpoch;
        Assert.Equal("published", SetupQueries.State("published", now.AddHours(-24).AddTicks(1), now.AddSeconds(1), now));
        Assert.Equal("expired", SetupQueries.State("published", now.AddHours(-24), now.AddSeconds(1), now));
        Assert.Equal("approved", SetupQueries.State("published", now.AddHours(-1), now, now));
        Assert.Equal("held", SetupQueries.State("held", now.AddHours(-24), now, now));
    }

    private static async Task<Scenario> CreateSutAsync(OperatorAdminTests.OperatorHost host)
    {
        var site = host.WithWebHostBuilder(builder => builder.UseSetting("IdentityPlatform:IssuerUri", Issuer));
        var options = new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost/admin/v1/") };
        var test = new Scenario(host, site.CreateClient(options), site.CreateClient(options));
        await host.SqlAsync("""
            UPDATE admin.operator_account SET grants=grants||ARRAY['applications.validate','applications.publish','applications.emergency'];
            """);
        await RegistryAdminPolicyTests.LoginAsync(test.Proposer, host.Credentials());
        await RegistryAdminPolicyTests.LoginAsync(test.Reviewer, host.Credentials() with { Name = "reviewer" });
        var index = await test.ReadAsync(Path);
        await host.SqlAsync($"""
            INSERT INTO identity_workload_directory VALUES (
              'inventory-server','inventory team','{index.GetProperty("environment").GetString()}',
              ARRAY['https://inventory.example.test'],'https://internal.example.test',ARRAY['10.1.2.3'],ARRAY['192.0.2.1'],
              '{test.Policy:D}','evidence',now()+interval '1 day','inventory-certificate');
            """);
        return test;
    }

    private sealed record Review(Guid Id, string Digest);

    private sealed class Scenario(OperatorAdminTests.OperatorHost host, HttpClient proposer, HttpClient reviewer)
    {
        internal Guid Policy { get; } = Guid.NewGuid();
        internal OperatorAdminTests.OperatorHost Host => host;
        internal HttpClient Proposer => proposer;
        internal HttpClient Reviewer => reviewer;

        internal Task<JsonElement> ReadAsync(string url) => proposer.GetFromJsonAsync<JsonElement>(url);

        internal async Task<Review> SubmitAsync(string url, SetupFields fields, long version)
        {
            (await proposer.PatchAsJsonAsync(url, new SaveSetup(Guid.NewGuid(), version, 6, fields))).EnsureSuccessStatusCode();
            var submit = new SubmitSetup(Guid.NewGuid(), version + 1, Policy, "Reviewed workload");
            (await proposer.PostAsJsonAsync(url + "/submit", submit)).EnsureSuccessStatusCode();
            var reviewed = await reviewer.GetFromJsonAsync<JsonElement>(url);
            var digest = reviewed.GetProperty("review").GetProperty("decision").GetProperty("digest").GetString()!;
            return new Review(submit.OperationId, digest);
        }

        internal async Task<Guid> DecideAsync(
            Review draft, string action, HttpStatusCode expected = HttpStatusCode.OK, bool proposerAction = false)
        {
            var grant = action switch
            {
                "approve" or "return" => "applications.approve",
                "cancel" => "applications.manage",
                "recover" => "applications.emergency",
                "verify" => "applications.validate",
                _ => "applications.publish"
            };
            var input = new Decision(Guid.NewGuid(), draft.Digest, "Review server ownership");
            var browser = proposerAction ? proposer : reviewer;
            var account = host.Credentials() with { Name = proposerAction ? "operator" : "reviewer" };
            await RegistryAdminPolicyTests.ProveAsync(host, browser, account, grant, input.OperationId,
                RegistrationDrafts.Intent(draft.Id, action, input));
            var url = $"registration-drafts/{draft.Id:D}/{action}";
            Assert.Equal(expected, (await browser.PostAsJsonAsync(url, input)).StatusCode);
            return input.OperationId;
        }

        internal Task ArrangeHeldRegistrationAsync(Guid id) => host.SqlAsync($"""
            INSERT INTO identity_products VALUES ('inventory',false,1,'inventory team','inventory-server',
              'https://internal.example.test/internal/identity/events');
            INSERT INTO "OpenIddictApplications"("Id","ClientId","ApplicationType","ClientType")
            SELECT candidate->'Registration'->>'ApplicationId',client_id,'web','confidential'
            FROM identity_registration_drafts WHERE id='{id:D}';
            INSERT INTO identity_client_registrations
              (application_id,client_id,product,platform,environment,client_type,display_name,
               redirect_uris,logout_uris,backchannel_logout_uri,event_endpoint_uri,scopes,key_references,
               owner,disabled,shared_device_default,updated_by,updated_at_utc,management_authority,active_revision,
               invitation_days,admission_held)
            SELECT candidate->'Registration'->>'ApplicationId',client_id,product,'web','development','confidential','Inventory',
              ARRAY['https://inventory.example.test/auth/identity/callback'], ARRAY['https://inventory.example.test/auth/identity/signed-out'],
              'https://internal.example.test/internal/identity/backchannel-logout',
              'https://internal.example.test/internal/identity/events',ARRAY['openid','profile','email'], ARRAY['inventory-web'],
              'inventory team',false,false,'operator',now(),'managed',1,3,true
            FROM identity_registration_drafts WHERE id='{id:D}';
            UPDATE identity_registration_drafts SET state='live',generation=1 WHERE id='{id:D}';
            UPDATE identity_application_setups SET closed=true WHERE draft_id='{id:D}';
            """);
    }
}
