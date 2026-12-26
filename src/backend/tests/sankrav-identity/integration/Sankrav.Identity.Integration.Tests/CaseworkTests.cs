using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;
using static Sankrav.Identity.Integration.Tests.OperatorAdminTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class CaseworkTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task NewClosureSupersedesStaleRevisionWhileDuplicateRequestsLeaveCurrentCaseAlone()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var secrets = Path.Combine(directory.FullName, "closure.json");
            var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: secrets);
            await using var host = new IdentityHostFactory(
                db.HostRuntimeConnectionString, secrets, db.LatestMigrationId, new QueryCountInterceptor());
            await AssertSupersessionAsync(host, db.HostRuntimeConnectionString);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task AssertSupersessionAsync(IdentityHostFactory host, string connection)
    {
        var user = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, connection, "closure@sankrav.test", "Closure review");
        using var scope = host.Services.CreateScope();
        var lifecycle = scope.ServiceProvider.GetRequiredService<IAccountLifecycleService>();
        var previous = Guid.NewGuid().ToString("D");
        var current = Guid.NewGuid().ToString("D");
        Assert.False((await lifecycle.RequestDeletionReviewAsync(user, previous, "operator", default)).IsError);
        Assert.False((await lifecycle.DisableAccountAsync(user, "Hold", "operator", default)).IsError);
        Assert.False((await lifecycle.RequestDeletionReviewAsync(user, previous, "operator", default)).IsError);
        Assert.False((await lifecycle.RequestDeletionReviewAsync(user, current, "operator", default)).IsError);
        Assert.False((await lifecycle.RequestDeletionReviewAsync(user, previous, "operator", default)).IsError);
        Assert.True((await lifecycle.RequestDeletionReviewAsync(user, "other", "operator", default)).IsError);
        await using var check = scope.ServiceProvider.GetRequiredService<NpgsqlDataSource>().CreateCommand("""
            SELECT count(*) FROM identity_cases WHERE actor=$1 AND kind='closure'
                AND ((id=$2 AND state='withdrawn') OR (id=$3 AND state='pending'))
            """);
        check.Parameters.AddWithValue(user);
        check.Parameters.AddWithValue(Guid.Parse(previous));
        check.Parameters.AddWithValue(Guid.Parse(current));
        Assert.Equal(2L, await check.ExecuteScalarAsync());
    }

    [Fact]
    public async Task ClosureActivation_RequiresSwitchAndDelayedNoticeAndCurrentIndependentAuthority()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedApprovedCaseAsync(app, "closure");
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        await AssertUnauthorisedActivationAsync(browser, "activate");
        Assert.Equal(HttpStatusCode.Forbidden, await ActivateCaseAsync(app, browser));
        await app.SqlAsync("UPDATE identity_feature_switches SET enabled=true WHERE name='closure_processing'");
        Assert.Equal(HttpStatusCode.Conflict,
            await ActivateCaseAsync(app, browser, change: new CaseChange(3, Guid.NewGuid(), "Stale version", "approve")));
        Assert.Equal(HttpStatusCode.Conflict, await ActivateCaseAsync(app, browser));
        await app.SqlAsync("""
            INSERT INTO identity_case_notices(case_id,version,destination,contact_revision,purpose,evidence_at,evidence_ref,due_at)
            VALUES ('90000000-0000-0000-0000-000000000005',3,'20000000-0000-0000-0000-000000000099',
                1,'closure',now()-interval '25 hours',gen_random_uuid(),now()-interval '1 hour');
            UPDATE admin.operator_account SET state='suspended' WHERE name='case-approver';
            """);
        Assert.Equal(HttpStatusCode.Conflict, await ActivateCaseAsync(app, browser));
        await app.SqlAsync("UPDATE admin.operator_account SET state='active' WHERE name='case-approver'");
        await app.SqlAsync("""
            UPDATE identity_product_links SET state='disconnected',protected_history=true,disconnected_at_utc=now()
            WHERE product='retail' AND actor='20000000-0000-0000-0000-000000000001'
            """);
        await ActivateAndReplayAsync(app, browser, "activate");
        await using var connection = new NpgsqlConnection(app.Owner);
        await connection.OpenAsync();
        await using var check = connection.CreateCommand();
        check.CommandText = """
            SELECT count(*) FROM identity_cases c JOIN "AspNetUsers" u ON u."Id"=c.actor
                WHERE c.id='90000000-0000-0000-0000-000000000005' AND c.state='closed' AND u."Status"='closed'
                AND EXISTS (SELECT 1 FROM identity_event_outbox o WHERE o.actor=c.actor AND o.product='retail'
                    AND o.event_type='AccountClosed')
            """;
        Assert.Equal(1L, await check.ExecuteScalarAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RecoveryActivation_RequiresDeliveryAndPreservesMfaRequirementWithoutExistingFactor(bool activeFactor)
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedApprovedCaseAsync(app, "lost_factor");
        await app.SqlAsync("""
            UPDATE "AspNetUsers" SET "TwoFactorEnabled"=true WHERE "Id"='20000000-0000-0000-0000-000000000001';
            INSERT INTO account_recovery_code(id,actor,batch_id,code_digest,created_at_utc)
            VALUES (gen_random_uuid(),'20000000-0000-0000-0000-000000000001',gen_random_uuid(),
                decode(repeat('02',32),'hex'),now());
            INSERT INTO identity_case_evidence VALUES
                ('90000000-0000-0000-0000-000000000005',gen_random_uuid(),'identity',now()-interval '4 days');
            """);
        if (activeFactor)
        {
            await app.SqlAsync("""
                INSERT INTO account_factor(id,actor,method,protected_secret,state,enrolled_at_utc)
                VALUES (gen_random_uuid(),'20000000-0000-0000-0000-000000000001','totp',
                    decode(repeat('01',32),'hex'),'active',now());
                """);
        }
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        await AssertUnauthorisedActivationAsync(browser, "activate-recovery");
        Assert.Equal(HttpStatusCode.Forbidden, await ActivateCaseAsync(app, browser, "activate-recovery"));
        await app.SqlAsync("UPDATE identity_feature_switches SET enabled=true WHERE name='recovery_activation'");
        Assert.Equal(HttpStatusCode.Conflict, await ActivateCaseAsync(app, browser, "activate-recovery"));
        await app.SqlAsync("""
            INSERT INTO identity_case_notices(case_id,version,destination,contact_revision,purpose,evidence_at,evidence_ref,due_at)
            VALUES ('90000000-0000-0000-0000-000000000005',3,'20000000-0000-0000-0000-000000000099',
                1,'lost_factor',now()-interval '25 hours',gen_random_uuid(),now()-interval '1 hour');
            """);
        await ActivateAndReplayAsync(app, browser, "activate-recovery");
        await using var connection = new NpgsqlConnection(app.Owner);
        await connection.OpenAsync();
        await using var check = connection.CreateCommand();
        check.CommandText = """
            SELECT EXISTS(SELECT 1 FROM identity_mfa_recovery_requirements r
                JOIN "AspNetUsers" u ON u."Id"=r.actor AND u.security_revision=r.security_revision
                JOIN identity_cases c ON c.id=r.case_id
                WHERE r.case_id='90000000-0000-0000-0000-000000000005' AND u."TwoFactorEnabled"
                    AND c.state='enrollment_required'
                    AND NOT EXISTS(SELECT 1 FROM account_factor f WHERE f.actor=r.actor AND f.state='active')
                    AND NOT EXISTS(SELECT 1 FROM account_recovery_code k WHERE k.actor=r.actor AND k.consumed_at_utc IS NULL))
            """;
        Assert.True((bool)(await check.ExecuteScalarAsync())!);
    }

    [Fact]
    public async Task ReopeningApprovedClosureInvalidatesPriorApprovalAndIncludesNewProductDependency()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedApprovedCaseAsync(app, "closure");
        await app.SqlAsync("""
            UPDATE admin.operator_account SET grants=grants||ARRAY['cases.propose'] WHERE name='operator';
            INSERT INTO identity_product_links(product,actor,state,linked_at_utc,updated_at_utc)
            VALUES ('garage','20000000-0000-0000-0000-000000000001','active',now(),now());
            """);
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var change = new CaseChange(4, Guid.NewGuid(), "New product review");
        const string id = "90000000-0000-0000-0000-000000000005";
        await SeedProofAsync(app, change, "cases.propose", $"case:{id}:reopen:4:{change.Reason}:reject");
        using var response = await browser.PostAsJsonAsync($"cases/{id}/reopen", change);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var state = await browser.GetStringAsync($"cases/{id}");
        Assert.Contains("garage", state, StringComparison.Ordinal);
        Assert.Contains("Pending", state, StringComparison.Ordinal);
        Assert.Contains("\"state\": \"review\"", state, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConcurrentProductHoldAndActivationCannotBothCommit()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedApprovedCaseAsync(app, "closure");
        await app.SqlAsync("""
            UPDATE identity_feature_switches SET enabled=true WHERE name='closure_processing';
            INSERT INTO identity_case_notices(case_id,version,destination,contact_revision,purpose,evidence_at,evidence_ref,due_at)
            VALUES ('90000000-0000-0000-0000-000000000005',3,'20000000-0000-0000-0000-000000000099',
                1,'closure',now()-interval '25 hours',gen_random_uuid(),now()-interval '1 hour');
            """);
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        await using var dataSource = NpgsqlDataSource.Create(app.Owner);
        var signals = new SignalStore(dataSource, TimeProvider.System, await SignalBudgetTests.RegisterAsync(app.Owner));
        var hold = new ProductReviewResponse(
            "race-hold", "20000000-0000-0000-0000-000000000001", "90000000-0000-0000-0000-000000000005", "Blocked", 2);
        var activation = ActivateCaseAsync(app, browser);
        var product = signals.ProcessReviewAsync("retail", hold, default);
        await Task.WhenAll(activation, product);
        Assert.NotEqual(await activation == HttpStatusCode.OK, !(await product).IsError);
    }

    private static async Task SeedApprovedCaseAsync(OperatorHost app, string kind)
    {
        await app.SqlAsync($$"""
            UPDATE admin.operator_account SET grants=grants||ARRAY['cases.read','cases.activate'] WHERE name='operator';
            INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes) VALUES
                ('90000000-0000-0000-0000-000000000001','case-proposer','90000000-0000-0000-0000-000000000003',
                    'active',ARRAY['cases.propose'],ARRAY['*']),
                ('90000000-0000-0000-0000-000000000002','case-approver','90000000-0000-0000-0000-000000000004',
                    'active',ARRAY['cases.decide'],ARRAY['*']);
            INSERT INTO identity_cases(id,actor,kind,state,version,security_revision,created_at,updated_at)
                VALUES ('90000000-0000-0000-0000-000000000005','20000000-0000-0000-0000-000000000001',
                    '{{kind}}','approved',4,1,now()-interval '3 days',now());
            INSERT INTO identity_case_dependencies(case_id,product,status)
            VALUES ('90000000-0000-0000-0000-000000000005','retail','Ready');
            INSERT INTO identity_case_proposals(case_id,version,proposer,proposer_version,recommendation,recorded) VALUES
                ('90000000-0000-0000-0000-000000000005',3,'90000000-0000-0000-0000-000000000001',
                    '90000000-0000-0000-0000-000000000003','approve',now()-interval '3 days');
            INSERT INTO identity_case_decisions VALUES
                ('90000000-0000-0000-0000-000000000005',3,'90000000-0000-0000-0000-000000000001',
                    '90000000-0000-0000-0000-000000000002','90000000-0000-0000-0000-000000000004',
                    'approve',now()-interval '3 days');
            INSERT INTO identity_case_evidence VALUES
                ('90000000-0000-0000-0000-000000000005','90000000-0000-0000-0000-000000000006',
                    '{{(kind == "closure" ? "retention" : "identity")}}',now()-interval '4 days');
            INSERT INTO identity_case_authorizations VALUES
                ('90000000-0000-0000-0000-000000000005',3,'90000000-0000-0000-0000-000000000006',
                    now()-interval '3 days',now()+interval '1 day');
            """);
    }

    private static async Task<HttpStatusCode> ActivateCaseAsync(
        OperatorHost app, HttpClient browser, string action = "activate", CaseChange? change = null)
    {
        const string id = "90000000-0000-0000-0000-000000000005";
        change ??= new CaseChange(4, Guid.NewGuid(), "Synthetic closure approval", "approve");
        await SeedProofAsync(app, change, "cases.activate", $"case:{id}:{action}:{change.Version}:{change.Reason}:approve");
        using var response = await browser.PostAsJsonAsync($"cases/{id}/{action}", change);
        return response.StatusCode;
    }

    private static async Task AssertUnauthorisedActivationAsync(HttpClient browser, string action)
    {
        const string id = "90000000-0000-0000-0000-000000000005";
        var change = new CaseChange(4, Guid.NewGuid(), "Synthetic activation", "approve");
        using var missingProof = await browser.PostAsJsonAsync($"cases/{id}/{action}", change);
        Assert.Equal(HttpStatusCode.Forbidden, missingProof.StatusCode);
        using var invalid = await browser.PostAsJsonAsync($"cases/{id}/{action}", change with { Reason = "" });
        Assert.Equal(HttpStatusCode.Forbidden, invalid.StatusCode);
    }

    private static async Task ActivateAndReplayAsync(OperatorHost app, HttpClient browser, string action)
    {
        var change = new CaseChange(4, Guid.NewGuid(), "Synthetic activation", "approve");
        Assert.Equal(HttpStatusCode.OK, await ActivateCaseAsync(app, browser, action, change));
        using var replay = await browser.PostAsJsonAsync($"cases/90000000-0000-0000-0000-000000000005/{action}", change);
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
    }

    private static async Task SeedProofAsync(OperatorHost app, CaseChange change, string grant, string intent)
    {
        // Seed only the single-use step-up record for this operation. Browser authentication and all case guards remain real.
        await using var connection = new NpgsqlConnection(app.Owner);
        await connection.OpenAsync();
        await using var proof = connection.CreateCommand();
        proof.CommandText = """
            INSERT INTO admin.operator_proof(session_id,operation_id,grant_name,intent_hash,expires)
                SELECT s.id,$1,$3,$2,now()+interval '1 minute' FROM admin.session s
                WHERE s.revoked IS NULL AND s.operator_id=(SELECT id FROM admin.operator_account WHERE name='operator')
            """;
        proof.Parameters.AddWithValue(change.OperationId);
        proof.Parameters.AddWithValue(OperatorContext.IntentHash(intent));
        proof.Parameters.AddWithValue(grant);
        await proof.ExecuteNonQueryAsync();
    }
}
