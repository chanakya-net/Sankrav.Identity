using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OperatorGovernanceTests(SharedPostgresFixture fixture)
{
    private const string Password = "synthetic-governance-password";

    [Fact]
    public async Task IndependentReviewChangesAuthorityAndRevokesOldSession()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        var target = await SeedAsync(app, "target", ["users.read"]);
        using var proposerBrowser = app.Browser();
        using var reviewerBrowser = app.Browser();
        using var targetBrowser = app.Browser();
        await SignInAsync(proposerBrowser, app.Credentials());
        await SignInAsync(reviewerBrowser, reviewer.Credentials());
        await SignInAsync(targetBrowser, target.Credentials());

        var command = new OperatorProposal(Guid.NewGuid(), target.Id, target.Version,
            "grants", ["sessions.read"], ["retail"], "Scope review");
        await ProveAsync(app, proposerBrowser, app.Credentials(), "roles.propose", command.OperationId, OperatorManagement.Intent(command));
        (await proposerBrowser.PostAsJsonAsync("grant-proposals", command)).EnsureSuccessStatusCode();

        var roles = await reviewerBrowser.GetFromJsonAsync<JsonElement>("roles");
        Assert.Contains(roles.GetProperty("items").EnumerateArray(), x => x.GetProperty("target").GetGuid() == target.Id);
        var decision = new OperatorDecision(Guid.NewGuid(), command.OperationId, "approved", "Reviewed scope");
        var intent = $"{decision.ProposalId:D}|{decision.Decision}|{decision.Reason}";
        var path = $"grant-proposals/{decision.ProposalId:D}/decisions";
        await ProveAsync(app, proposerBrowser, app.Credentials(), "roles.approve", decision.OperationId, intent);
        Assert.Equal(HttpStatusCode.Conflict, (await proposerBrowser.PostAsJsonAsync(path, decision)).StatusCode);
        await ProveAsync(app, reviewerBrowser, reviewer.Credentials(), "roles.approve", decision.OperationId, intent);
        (await reviewerBrowser.PostAsJsonAsync(path, decision)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.OK, (await reviewerBrowser.PostAsJsonAsync(path, decision)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await targetBrowser.GetAsync("session")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await proposerBrowser.GetAsync("operator-receipts/" + decision.OperationId)).StatusCode);

        await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='target'");
        await SignInAsync(targetBrowser, target.Credentials());
        var descriptor = await targetBrowser.GetFromJsonAsync<JsonElement>("session");
        Assert.Equal("retail", descriptor.GetProperty("productScopes")[0].GetString());
        Assert.DoesNotContain("users.read", descriptor.GetProperty("grants").EnumerateArray().Select(x => x.GetString()));
        Assert.Equal(HttpStatusCode.Forbidden, (await targetBrowser.GetAsync("operators")).StatusCode);
    }

    [Fact]
    public async Task InvitationAndRecoveryRequireIndependentReviewAndKeepCredentialsRestricted()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        var target = await SeedAsync(app, "target", ["users.read"]);
        using var proposerBrowser = app.Browser();
        using var reviewerBrowser = app.Browser();
        await SignInAsync(proposerBrowser, app.Credentials());
        await SignInAsync(reviewerBrowser, reviewer.Credentials());
        var invite = new OperatorInvite(Guid.NewGuid(), "candidate", "verified-ticket", "Approved onboarding");
        await ProveAsync(app, proposerBrowser, app.Credentials(), "operators.invite", invite.OperationId,
            $"{invite.Name}|{invite.DeliveryRef}|{invite.Reason}");
        (await proposerBrowser.PostAsJsonAsync("operator-invitations", invite)).EnsureSuccessStatusCode();
        var review = new InvitationDecision(Guid.NewGuid(), "Independent review");
        var invitePath = $"operator-invitations/{invite.OperationId:D}/approve";
        var intent = $"{invite.OperationId:D}|approve|{review.Reason}";
        await ProveAsync(app, proposerBrowser, app.Credentials(), "roles.approve", review.OperationId, intent);
        Assert.Equal(HttpStatusCode.Conflict, (await proposerBrowser.PostAsJsonAsync(invitePath, review)).StatusCode);
        await ProveAsync(app, reviewerBrowser, reviewer.Credentials(), "roles.approve", review.OperationId, intent);
        (await reviewerBrowser.PostAsJsonAsync(invitePath, review)).EnsureSuccessStatusCode();
        var invitations = await reviewerBrowser.GetFromJsonAsync<JsonElement>("operator-invitations");
        Assert.True(Assert.Single(invitations.GetProperty("items").EnumerateArray()).GetProperty("approved").GetBoolean());

        var recovery = new RecoveryRequest(Guid.NewGuid(), target.Id, target.Version, "Verified recovery incident");
        await ProveAsync(app, proposerBrowser, app.Credentials(), "operators.recover", recovery.OperationId,
            $"{target.Id:D}|{target.Version:D}|{recovery.IncidentRef}");
        (await proposerBrowser.PostAsJsonAsync("operator-recovery", recovery)).EnsureSuccessStatusCode();
        var recoveryReview = new RecoveryReview(Guid.NewGuid(), "Evidence verified");
        await ProveAsync(app, reviewerBrowser, reviewer.Credentials(), "roles.approve", recoveryReview.OperationId,
            $"{recovery.OperationId:D}|{recoveryReview.Reason}");
        (await reviewerBrowser.PostAsJsonAsync($"operator-recovery/{recovery.OperationId:D}/approve", recoveryReview))
            .EnsureSuccessStatusCode();
        var cases = await reviewerBrowser.GetFromJsonAsync<JsonElement>("operator-recovery");
        Assert.True(Assert.Single(cases.GetProperty("items").EnumerateArray()).GetProperty("approved").GetBoolean());

        await using var conn = new NpgsqlConnection(app.Runtime);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT password_hash,totp_secret FROM admin.operator_factor";
        var denied = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteReaderAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, denied.SqlState);
    }

    [Fact]
    public async Task InvitationsRejectInvalidOrUnprovedCommandsAndOnlyOwnerMayCancel()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        using var owner = app.Browser();
        using var second = app.Browser();
        await SignInAsync(owner, app.Credentials());
        await SignInAsync(second, reviewer.Credentials());

        var invitation = new OperatorInvite(Guid.NewGuid(), "candidate", "delivery", "Verified request");
        const string path = "operator-invitations";
        Assert.Equal(HttpStatusCode.BadRequest, (await owner.PostAsJsonAsync(path, invitation with { Name = "?" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await owner.PostAsJsonAsync(path, invitation)).StatusCode);
        await ProveAsync(app, owner, app.Credentials(), "operators.invite", invitation.OperationId,
            $"{invitation.Name}|{invitation.DeliveryRef}|{invitation.Reason}");
        (await owner.PostAsJsonAsync(path, invitation)).EnsureSuccessStatusCode();
        (await owner.PostAsJsonAsync(path, invitation)).EnsureSuccessStatusCode();
        var duplicate = invitation with { OperationId = Guid.NewGuid() };
        await ProveAsync(app, owner, app.Credentials(), "operators.invite", duplicate.OperationId,
            $"{duplicate.Name}|{duplicate.DeliveryRef}|{duplicate.Reason}");
        Assert.Equal(HttpStatusCode.Conflict, (await owner.PostAsJsonAsync(path, duplicate)).StatusCode);

        var decision = new InvitationDecision(Guid.NewGuid(), "Review cancellation");
        var cancel = $"{path}/{invitation.OperationId:D}/cancel";
        var approve = $"{path}/{invitation.OperationId:D}/approve";
        Assert.Equal(HttpStatusCode.BadRequest, (await owner.PostAsJsonAsync(cancel, decision with { Reason = "" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await owner.PostAsJsonAsync(cancel, decision)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await second.PostAsJsonAsync(approve, decision with { Reason = "" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await second.PostAsJsonAsync(approve, decision)).StatusCode);
        var intent = $"{invitation.OperationId:D}|cancel|{decision.Reason}";
        await ProveAsync(app, second, reviewer.Credentials(), "operators.invite", decision.OperationId, intent);
        Assert.Equal(HttpStatusCode.Conflict, (await second.PostAsJsonAsync(cancel, decision)).StatusCode);
        await ProveAsync(app, owner, app.Credentials(), "operators.invite", decision.OperationId, intent);
        (await owner.PostAsJsonAsync(cancel, decision)).EnsureSuccessStatusCode();
        (await owner.PostAsJsonAsync(cancel, decision)).EnsureSuccessStatusCode();
        var items = await owner.GetFromJsonAsync<JsonElement>(path);
        Assert.Empty(items.GetProperty("items").EnumerateArray());
        var renewed = invitation with { OperationId = Guid.NewGuid() };
        await ProveAsync(app, owner, app.Credentials(), "operators.invite", renewed.OperationId,
            $"{renewed.Name}|{renewed.DeliveryRef}|{renewed.Reason}");
        (await owner.PostAsJsonAsync(path, renewed)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task GovernanceListingIsBoundedAndStaleOrProtectedChangesAreRefused()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        var target = await SeedAsync(app, "target", ["users.read"]);
        using var owner = app.Browser();
        using var second = app.Browser();
        await SignInAsync(owner, app.Credentials());
        await SignInAsync(second, reviewer.Credentials());
        await app.SqlAsync("""
            INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
            SELECT gen_random_uuid(),'synthetic-'||n,gen_random_uuid(),'invited',ARRAY[]::text[],ARRAY[]::text[]
            FROM generate_series(1,52) n;
            """);
        var page = await owner.GetFromJsonAsync<JsonElement>("operators");
        Assert.Equal(50, page.GetProperty("items").GetArrayLength());
        var rest = await owner.GetFromJsonAsync<JsonElement>("operators?cursor=" + page.GetProperty("next").GetGuid());
        Assert.Equal(5, rest.GetProperty("items").GetArrayLength());

        var proposal = new OperatorProposal(Guid.NewGuid(), target.Id, Guid.NewGuid(),
            "grants", ["users.read"], ["*"], "Stale version");
        Assert.Equal(HttpStatusCode.BadRequest,
            (await owner.PostAsJsonAsync("grant-proposals", proposal with { Action = "?" })).StatusCode);
        await ProveAsync(app, owner, app.Credentials(), "roles.propose", proposal.OperationId, OperatorManagement.Intent(proposal));
        Assert.Equal(HttpStatusCode.Conflict, (await owner.PostAsJsonAsync("grant-proposals", proposal)).StatusCode);
        proposal = proposal with { OperationId = Guid.NewGuid(), Version = target.Version };
        await ProveAsync(app, owner, app.Credentials(), "roles.propose", proposal.OperationId, OperatorManagement.Intent(proposal));
        (await owner.PostAsJsonAsync("grant-proposals", proposal)).EnsureSuccessStatusCode();
        await app.SqlAsync("UPDATE admin.operator_account SET protected=true WHERE name='target'");
        var decision = new OperatorDecision(Guid.NewGuid(), proposal.OperationId, "approved", "Approve scope");
        var path = $"grant-proposals/{proposal.OperationId:D}/decisions";
        Assert.Equal(HttpStatusCode.BadRequest, (await second.PostAsJsonAsync(path, decision with { Decision = "?" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await second.PostAsJsonAsync(path, decision)).StatusCode);
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", decision.OperationId,
            $"{decision.ProposalId:D}|{decision.Decision}|{decision.Reason}");
        Assert.Equal(HttpStatusCode.Conflict, (await second.PostAsJsonAsync(path, decision)).StatusCode);
        decision = decision with { OperationId = Guid.NewGuid(), Decision = "rejected" };
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", decision.OperationId,
            $"{decision.ProposalId:D}|{decision.Decision}|{decision.Reason}");
        (await second.PostAsJsonAsync(path, decision)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task RecoveryRejectsBadInputsAndSelfReviewAndReplaysTheCommittedDecision()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        var target = await SeedAsync(app, "target", ["users.read"]);
        using var owner = app.Browser();
        using var second = app.Browser();
        using var targetBrowser = app.Browser();
        await SignInAsync(owner, app.Credentials());
        await SignInAsync(second, reviewer.Credentials());
        await SignInAsync(targetBrowser, target.Credentials());
        const string path = "operator-recovery";
        var request = new RecoveryRequest(Guid.NewGuid(), target.Id, target.Version, "Recovery incident");
        Assert.Equal(HttpStatusCode.BadRequest, (await owner.PostAsJsonAsync(path, request with { IncidentRef = "" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await owner.PostAsJsonAsync(path, request)).StatusCode);
        var stale = request with { OperationId = Guid.NewGuid(), Version = Guid.NewGuid() };
        await ProveAsync(app, owner, app.Credentials(), "operators.recover", stale.OperationId,
            $"{stale.Target:D}|{stale.Version:D}|{stale.IncidentRef}");
        Assert.Equal(HttpStatusCode.Conflict, (await owner.PostAsJsonAsync(path, stale)).StatusCode);
        await ProveAsync(app, owner, app.Credentials(), "operators.recover", request.OperationId,
            $"{request.Target:D}|{request.Version:D}|{request.IncidentRef}");
        (await owner.PostAsJsonAsync(path, request)).EnsureSuccessStatusCode();
        (await owner.PostAsJsonAsync(path, request)).EnsureSuccessStatusCode();

        var review = new RecoveryReview(Guid.NewGuid(), "Recovery review");
        var approval = $"{path}/{request.OperationId:D}/approve";
        Assert.Equal(HttpStatusCode.BadRequest, (await second.PostAsJsonAsync(approval, review with { Reason = "" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await second.PostAsJsonAsync(approval, review)).StatusCode);
        await ProveAsync(app, owner, app.Credentials(), "roles.approve", review.OperationId, $"{request.OperationId:D}|{review.Reason}");
        Assert.Equal(HttpStatusCode.Conflict, (await owner.PostAsJsonAsync(approval, review)).StatusCode);
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", review.OperationId,
            $"{request.OperationId:D}|{review.Reason}");
        (await second.PostAsJsonAsync(approval, review)).EnsureSuccessStatusCode();
        (await second.PostAsJsonAsync(approval, review)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Unauthorized, (await targetBrowser.GetAsync("session")).StatusCode);
    }

    [Fact]
    public async Task RecoveryAndPrivilegeChangesCannotRemoveTheLastRecoveryPair()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", ["roles.read", "roles.propose", "roles.approve", "operators.read"]);
        var target = await SeedAsync(app, "target", OperatorManagement.CoreGrants);
        using var owner = app.Browser();
        using var second = app.Browser();
        using var affected = app.Browser();
        await SignInAsync(owner, app.Credentials());
        await SignInAsync(second, reviewer.Credentials());
        await SignInAsync(affected, target.Credentials());

        var proposal = new OperatorProposal(Guid.NewGuid(), target.Id, target.Version,
            "suspend", [], [], "Review suspension");
        await ProveAsync(app, owner, app.Credentials(), "roles.propose", proposal.OperationId, OperatorManagement.Intent(proposal));
        (await owner.PostAsJsonAsync("grant-proposals", proposal)).EnsureSuccessStatusCode();
        var decision = new OperatorDecision(Guid.NewGuid(), proposal.OperationId, "approved", "Suspend operator");
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", decision.OperationId,
            $"{proposal.OperationId:D}|{decision.Decision}|{decision.Reason}");
        Assert.Equal(HttpStatusCode.Conflict,
            (await second.PostAsJsonAsync($"grant-proposals/{proposal.OperationId:D}/decisions", decision)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await affected.GetAsync("session")).StatusCode);

        var request = new RecoveryRequest(Guid.NewGuid(), target.Id, target.Version, "Recovery incident");
        await ProveAsync(app, owner, app.Credentials(), "operators.recover", request.OperationId,
            $"{target.Id:D}|{target.Version:D}|{request.IncidentRef}");
        (await owner.PostAsJsonAsync("operator-recovery", request)).EnsureSuccessStatusCode();
        var review = new RecoveryReview(Guid.NewGuid(), "Recovery review");
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", review.OperationId,
            $"{request.OperationId:D}|{review.Reason}");
        Assert.Equal(HttpStatusCode.Conflict,
            (await second.PostAsJsonAsync($"operator-recovery/{request.OperationId:D}/approve", review)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await affected.GetAsync("session")).StatusCode);
    }

    [Fact]
    public async Task UnknownNamesAndInvalidFreshProofAreRejectedWithoutIssuingAuthority()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await OperatorAdminTests.StartAsync(browser);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await browser.PostAsJsonAsync("session/login", new Login("unknown", Password, "123456"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await browser.PostAsJsonAsync("session/login", new Login("", Password, "123456"))).StatusCode);
        await SignInAsync(browser, app.Credentials());
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsJsonAsync("session/step-up",
            new StepUp(Password, "123456", "unknown", Guid.NewGuid(), "reviewed"))).StatusCode);
        await using var connection = new NpgsqlConnection(app.Runtime);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT step FROM admin.last_factor";
        var denied = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteScalarAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, denied.SqlState);
        cmd.CommandText = "UPDATE admin.session SET version=gen_random_uuid()";
        denied = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, denied.SqlState);
    }

    [Fact]
    public void CommandIntentMatchesBrowserContractWithUnicodeAndOptionalFields()
    {
        var account = new AccountChange(Guid.Parse("20000000-0000-0000-0000-000000000001"), 1,
            Guid.NewGuid(), "disable", "Reviewed Ω");
        Assert.Equal("448A4FA18B4D35AC07E64E5962D4BA816A26F11E03A8A4A3AEEE6FA6EFC93FD0", AccountCommands.Intent(account));
        var key = new PlatformChange(Guid.NewGuid(), "oidc:next", "register-next", "Rotation", "new") { Replacement = "" };
        Assert.Equal("79273B4D3BF5E898F728590C0F1F757528CF2A3FEF4DC37F4882272E5F5615D2", WorkspaceEndpoints.Intent("keys", key));
        Assert.NotEqual(WorkspaceEndpoints.Intent("keys", key), WorkspaceEndpoints.Intent("keys", key with { Replacement = null }));
    }

    [Fact]
    public async Task StaleApprovedRecoveryCanBeCancelledAndReplacedWithoutReactivatingCompromisedFactors()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        var target = await SeedAsync(app, "target", ["users.read"]);
        using var owner = app.Browser();
        using var second = app.Browser();
        using var affected = app.Browser();
        await SignInAsync(owner, app.Credentials());
        await SignInAsync(second, reviewer.Credentials());
        await SignInAsync(affected, target.Credentials());

        const string path = "operator-recovery";
        var request = new RecoveryRequest(Guid.NewGuid(), target.Id, target.Version, "Recovery incident");
        await ProveAsync(app, owner, app.Credentials(), "operators.recover", request.OperationId,
            $"{request.Target:D}|{request.Version:D}|{request.IncidentRef}");
        (await owner.PostAsJsonAsync(path, request)).EnsureSuccessStatusCode();
        var review = new RecoveryReview(Guid.NewGuid(), "Verified review");
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", review.OperationId,
            $"{request.OperationId:D}|{review.Reason}");
        (await second.PostAsJsonAsync($"{path}/{request.OperationId:D}/approve", review)).EnsureSuccessStatusCode();
        await app.SqlAsync("UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='operator'");
        var cases = await second.GetFromJsonAsync<JsonElement>(path);
        Assert.True(Assert.Single(cases.GetProperty("items").EnumerateArray()).GetProperty("stale").GetBoolean());

        var cancel = new RecoveryReview(Guid.NewGuid(), "Requester changed");
        var cancelPath = $"{path}/{request.OperationId:D}/cancel";
        Assert.Equal(HttpStatusCode.BadRequest, (await second.PostAsJsonAsync(cancelPath, cancel with { Reason = "" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await second.PostAsJsonAsync(cancelPath, cancel)).StatusCode);
        await ProveAsync(app, second, reviewer.Credentials(), "operators.recover", cancel.OperationId,
            $"{request.OperationId:D}|cancel|{cancel.Reason}");
        (await second.PostAsJsonAsync(cancelPath, cancel)).EnsureSuccessStatusCode();
        (await second.PostAsJsonAsync(cancelPath, cancel)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Unauthorized, (await affected.GetAsync("session")).StatusCode);
        var directory = await second.GetFromJsonAsync<JsonElement>("operators");
        var frozen = Assert.Single(directory.GetProperty("items").EnumerateArray(),
            row => row.GetProperty("id").GetGuid() == target.Id);
        Assert.Equal("recovery_pending", frozen.GetProperty("state").GetString());

        var replacement = request with { OperationId = Guid.NewGuid(), Version = frozen.GetProperty("version").GetGuid() };
        await ProveAsync(app, second, reviewer.Credentials(), "operators.recover", replacement.OperationId,
            $"{replacement.Target:D}|{replacement.Version:D}|{replacement.IncidentRef}");
        (await second.PostAsJsonAsync(path, replacement)).EnsureSuccessStatusCode();
        await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='operator'");
        await SignInAsync(owner, app.Credentials());
        var replacementReview = new RecoveryReview(Guid.NewGuid(), "Independent replacement");
        await ProveAsync(app, owner, app.Credentials(), "roles.approve", replacementReview.OperationId,
            $"{replacement.OperationId:D}|{replacementReview.Reason}");
        (await owner.PostAsJsonAsync($"{path}/{replacement.OperationId:D}/approve", replacementReview)).EnsureSuccessStatusCode();
        await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='target'");
        await OperatorAdminTests.StartAsync(affected);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await affected.PostAsJsonAsync("session/login", target.Credentials())).StatusCode);
    }

    [Fact]
    public async Task StaleGrantProposalsDoNotHideCurrentWorkAndCanBeRejectedAfterProposerChanges()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        var target = await SeedAsync(app, "target", ["users.read"]);
        using var owner = app.Browser();
        using var second = app.Browser();
        await SignInAsync(owner, app.Credentials());
        await SignInAsync(second, reviewer.Credentials());
        var proposal = new OperatorProposal(Guid.NewGuid(), target.Id, target.Version,
            "grants", ["sessions.read"], ["retail"], "Proposed scope");
        await ProveAsync(app, owner, app.Credentials(), "roles.propose", proposal.OperationId, OperatorManagement.Intent(proposal));
        (await owner.PostAsJsonAsync("grant-proposals", proposal)).EnsureSuccessStatusCode();
        await app.SqlAsync($"""
            INSERT INTO admin.operator_proposal(id,target,proposer,proposer_version,target_version,action,grants,product_scopes,reason)
            SELECT gen_random_uuid(),'{target.Id:D}',o.id,o.version,'{target.Version:D}',
                'grants',ARRAY[]::text[],ARRAY['*'],'Synthetic stale'
            FROM admin.operator_account o CROSS JOIN generate_series(1,52) WHERE o.name='operator';
            UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='operator';
            """);
        await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='operator'");
        await SignInAsync(owner, app.Credentials());
        var current = proposal with { OperationId = Guid.NewGuid() };
        await ProveAsync(app, owner, app.Credentials(), "roles.propose", current.OperationId, OperatorManagement.Intent(current));
        (await owner.PostAsJsonAsync("grant-proposals", current)).EnsureSuccessStatusCode();
        var roles = await second.GetFromJsonAsync<JsonElement>("roles");
        var first = roles.GetProperty("items")[0];
        Assert.Equal(current.OperationId, first.GetProperty("id").GetGuid());
        Assert.False(first.GetProperty("stale").GetBoolean());

        var decision = new OperatorDecision(Guid.NewGuid(), proposal.OperationId, "approved", "Review stale proposal");
        var path = $"grant-proposals/{proposal.OperationId:D}/decisions";
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", decision.OperationId,
            $"{proposal.OperationId:D}|{decision.Decision}|{decision.Reason}");
        Assert.Equal(HttpStatusCode.Conflict, (await second.PostAsJsonAsync(path, decision)).StatusCode);
        decision = decision with { OperationId = Guid.NewGuid(), Decision = "rejected" };
        await ProveAsync(app, second, reviewer.Credentials(), "roles.approve", decision.OperationId,
            $"{proposal.OperationId:D}|{decision.Decision}|{decision.Reason}");
        (await second.PostAsJsonAsync(path, decision)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ExpiredUnapprovedRecoveryMayBeCancelledByAnotherAuthorizedOperator()
    {
        await using var app = await CreateSutAsync();
        var reviewer = await SeedAsync(app, "reviewer", OperatorManagement.CoreGrants);
        var target = await SeedAsync(app, "target", ["users.read"]);
        using var owner = app.Browser();
        using var second = app.Browser();
        using var affected = app.Browser();
        await SignInAsync(owner, app.Credentials());
        await SignInAsync(second, reviewer.Credentials());
        await SignInAsync(affected, target.Credentials());
        var request = new RecoveryRequest(Guid.NewGuid(), target.Id, target.Version, "Unapproved recovery");
        await ProveAsync(app, owner, app.Credentials(), "operators.recover", request.OperationId,
            $"{request.Target:D}|{request.Version:D}|{request.IncidentRef}");
        (await owner.PostAsJsonAsync("operator-recovery", request)).EnsureSuccessStatusCode();
        await app.SqlAsync("UPDATE admin.operator_recovery SET recorded=now()-interval '8 days'");
        var cancel = new RecoveryReview(Guid.NewGuid(), "Expired review");
        await ProveAsync(app, second, reviewer.Credentials(), "operators.recover", cancel.OperationId,
            $"{request.OperationId:D}|cancel|{cancel.Reason}");
        (await second.PostAsJsonAsync($"operator-recovery/{request.OperationId:D}/cancel", cancel)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.OK, (await affected.GetAsync("session")).StatusCode);
        var replacement = request with { OperationId = Guid.NewGuid() };
        await ProveAsync(app, second, reviewer.Credentials(), "operators.recover", replacement.OperationId,
            $"{replacement.Target:D}|{replacement.Version:D}|{replacement.IncidentRef}");
        (await second.PostAsJsonAsync("operator-recovery", replacement)).EnsureSuccessStatusCode();
    }

    private Task<OperatorAdminTests.OperatorHost> CreateSutAsync() =>
        new OperatorAdminTests(fixture).CreateSutAsync();

    private static async Task<Principal> SeedAsync(OperatorAdminTests.OperatorHost app, string name, string[] grants)
    {
        var principal = new Principal(Guid.NewGuid(), Guid.NewGuid(), name, RandomNumberGenerator.GetBytes(20));
        await using var conn = new NpgsqlConnection(app.Owner);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH principal AS (
                INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
                VALUES ($1,$2,$3,'active',$4,ARRAY['*']) RETURNING id
            )
            INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret) SELECT id,$5,$6 FROM principal
            """;
        cmd.Parameters.AddWithValue(principal.Id);
        cmd.Parameters.AddWithValue(name);
        cmd.Parameters.AddWithValue(principal.Version);
        cmd.Parameters.AddWithValue(grants);
        cmd.Parameters.AddWithValue(new PasswordHasher<string>().HashPassword(name, Password));
        cmd.Parameters.AddWithValue(TotpAlgorithm.Base32Encode(principal.Key));
        await cmd.ExecuteNonQueryAsync();
        return principal;
    }

    private static async Task SignInAsync(HttpClient client, Login credentials)
    {
        await OperatorAdminTests.StartAsync(client);
        await OperatorAdminTests.LoginAsync(client, credentials);
    }

    private static async Task ProveAsync(
        OperatorAdminTests.OperatorHost app, HttpClient client, Login credentials, string grant, Guid operation, string intent)
    {
        await app.SqlAsync($"UPDATE admin.last_factor SET step=step-1 WHERE operator_name='{credentials.Name}'");
        var response = await client.PostAsJsonAsync("session/step-up",
            new StepUp(credentials.Password, credentials.Code, grant, operation, intent));
        response.EnsureSuccessStatusCode();
        var descriptor = await response.Content.ReadFromJsonAsync<JsonElement>();
        OperatorAdminTests.SetToken(client, descriptor.GetProperty("csrf").GetString()!);
    }

    private sealed record Principal(Guid Id, Guid Version, string Name, byte[] Key)
    {
        internal Login Credentials() =>
            new(Name, Password, TotpAlgorithm.ComputeCode(Key, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30));
    }
}
