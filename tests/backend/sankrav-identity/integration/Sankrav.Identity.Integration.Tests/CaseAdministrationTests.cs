using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Portal;
using static Sankrav.Identity.Integration.Tests.OperatorAdminTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class CaseAdministrationTests(SharedPostgresFixture fixture)
{
    private const string CaseId = "90000000-0000-0000-0000-000000000005";
    private const string EvidenceId = "90000000-0000-0000-0000-000000000006";
    private const string ReviewerId = "90000000-0000-0000-0000-000000000002";

    [Fact]
    public async Task AssignmentAndEvidenceAreVersionedAndIndependentDecisionRequiresAnotherOperator()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedCaseAsync(app);
        var reviewer = await SeedReviewerAsync(app);
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("cases")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync($"cases/{CaseId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync($"cases/{Guid.NewGuid():D}")).StatusCode);
        await VerifyRejectedClaimsAsync(browser);
        Assert.Equal(HttpStatusCode.NotFound, await AccessEvidenceAsync(app, browser, 1));
        Assert.Equal(HttpStatusCode.OK, await ChangeAsync(app, browser, "operator", "claim", 1));
        Assert.Equal(HttpStatusCode.Conflict, await ChangeAsync(app, browser, "operator", "claim", 1));
        Assert.Equal(HttpStatusCode.OK, await AccessEvidenceAsync(app, browser, 2));
        Assert.Equal(HttpStatusCode.NotFound, await AccessEvidenceAsync(app, browser, 2, reference: Guid.NewGuid()));
        using var missingProof = await browser.PostAsJsonAsync($"cases/{CaseId}/evidence-access",
            new EvidenceRequest(Guid.Parse(EvidenceId), 2, Guid.NewGuid()));
        Assert.Equal(HttpStatusCode.Forbidden, missingProof.StatusCode);
        using var invalidEvidence = await browser.PostAsJsonAsync($"cases/{CaseId}/evidence-access",
            new EvidenceRequest(Guid.Parse(EvidenceId), 2, Guid.Empty));
        Assert.Equal(HttpStatusCode.Forbidden, invalidEvidence.StatusCode);
        Assert.Equal(HttpStatusCode.OK, await ChangeAsync(app, browser, "operator", "proposals", 2));
        Assert.Equal(HttpStatusCode.Conflict, await ChangeAsync(app, browser, "operator", "decisions", 3));
        using var second = app.Browser();
        await StartAsync(second);
        await LoginAsync(second, reviewer);
        Assert.Equal(HttpStatusCode.NotFound, await AccessEvidenceAsync(app, second, 3, "reviewer"));
        Assert.Equal(HttpStatusCode.OK, await ChangeAsync(app, second, "reviewer", "decisions", 3));
        Assert.Equal(HttpStatusCode.Conflict, await ChangeAsync(app, second, "reviewer", "decisions", 3));
        var detail = await browser.GetStringAsync($"cases/{CaseId}");
        Assert.Contains("rejected", detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TransferInvalidatesOldAssignmentAndExactReceiptRetriesReturnCommittedVersion()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedCaseAsync(app);
        await SeedReviewerAsync(app);
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var claim = new CaseChange(1, Guid.NewGuid(), "Claim synthetic case");
        await SeedProofAsync(app, "operator", "cases.claim", claim.OperationId, $"case:{CaseId}:claim:1:{claim.Reason}:reject");
        using var claimed = await browser.PostAsJsonAsync($"cases/{CaseId}/claim", claim);
        Assert.Equal(HttpStatusCode.OK, claimed.StatusCode);
        using var replay = await browser.PostAsJsonAsync($"cases/{CaseId}/claim", claim);
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
        using var conflict = await browser.PostAsJsonAsync($"cases/{CaseId}/claim", claim with { Reason = "Different reason" });
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        var transfer = new CaseChange(2, Guid.NewGuid(), "Transfer synthetic case", Target: Guid.Parse(ReviewerId));
        var intent = $"case:{CaseId}:transfer:2:{transfer.Reason}:reject:{ReviewerId}";
        await SeedProofAsync(app, "operator", "cases.claim", transfer.OperationId, intent);
        using var transferred = await browser.PostAsJsonAsync($"cases/{CaseId}/transfer", transfer);
        Assert.Equal(HttpStatusCode.OK, transferred.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, await AccessEvidenceAsync(app, browser, 3));
        var detail = await browser.GetStringAsync($"cases/{CaseId}");
        Assert.Contains(ReviewerId, detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ReclaimIsDeniedWhileAssignedOperatorIsEligibleAndAllowedAfterSuspension()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await SeedCaseAsync(app);
        var reviewer = await SeedReviewerAsync(app);
        using var first = app.Browser();
        await StartAsync(first);
        await LoginAsync(first, app.Credentials());
        Assert.Equal(HttpStatusCode.OK, await ChangeAsync(app, first, "operator", "claim", 1));
        using var second = app.Browser();
        await StartAsync(second);
        await LoginAsync(second, reviewer);
        Assert.Equal(HttpStatusCode.Conflict, await ChangeAsync(app, second, "reviewer", "claim", 2));
        await app.SqlAsync("UPDATE admin.operator_account SET state='suspended' WHERE name='operator'");
        Assert.Equal(HttpStatusCode.OK, await ChangeAsync(app, second, "reviewer", "claim", 2));
        Assert.Equal(HttpStatusCode.OK, await AccessEvidenceAsync(app, second, 3, "reviewer"));
    }

    private static async Task VerifyRejectedClaimsAsync(HttpClient browser)
    {
        var change = new CaseChange(1, Guid.NewGuid(), "Claim without proof");
        using var unproved = await browser.PostAsJsonAsync($"cases/{CaseId}/claim", change);
        Assert.Equal(HttpStatusCode.Forbidden, unproved.StatusCode);
        using var invalid = await browser.PostAsJsonAsync($"cases/{CaseId}/claim", change with { Reason = "" });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
    }

    private static async Task SeedCaseAsync(OperatorHost app)
    {
        await app.SqlAsync("""
            UPDATE admin.operator_account SET grants=grants||ARRAY[
                'cases.read','cases.claim','cases.propose','cases.decide','cases.evidence'] WHERE name='operator';
            INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
            VALUES ('90000000-0000-0000-0000-000000000005','20000000-0000-0000-0000-000000000001','closure','pending',1,now(),now());
            INSERT INTO identity_case_evidence VALUES
                ('90000000-0000-0000-0000-000000000005','90000000-0000-0000-0000-000000000006','retention',now());
            """);
    }

    private static async Task<Login> SeedReviewerAsync(OperatorHost app)
    {
        const string password = "Synthetic reviewer password";
        var key = RandomNumberGenerator.GetBytes(20);
        await using var connection = new NpgsqlConnection(app.Owner);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH created AS (
                INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
                VALUES ($1,'reviewer',gen_random_uuid(),'active',
                    ARRAY['cases.read','cases.decide','cases.evidence','cases.claim'],ARRAY['*'])
                RETURNING id
            )
            INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret)
            SELECT id,$2,$3 FROM created
            """;
        cmd.Parameters.AddWithValue(Guid.Parse(ReviewerId));
        cmd.Parameters.AddWithValue(new PasswordHasher<string>().HashPassword("reviewer", password));
        cmd.Parameters.AddWithValue(TotpAlgorithm.Base32Encode(key));
        await cmd.ExecuteNonQueryAsync();
        return new Login("reviewer", password, TotpAlgorithm.ComputeCode(key, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30));
    }

    private static async Task<HttpStatusCode> ChangeAsync(
        OperatorHost app, HttpClient browser, string name, string action, long version)
    {
        var command = new CaseChange(version, Guid.NewGuid(), "Synthetic case review");
        var grant = action switch
        {
            "claim" => "cases.claim",
            "proposals" => "cases.propose",
            _ => "cases.decide",
        };
        var intent = $"case:{CaseId}:{action}:{version}:{command.Reason}:reject";
        await SeedProofAsync(app, name, grant, command.OperationId, intent);
        using var response = await browser.PostAsJsonAsync($"cases/{CaseId}/{action}", command);
        return response.StatusCode;
    }

    private static async Task<HttpStatusCode> AccessEvidenceAsync(
        OperatorHost app, HttpClient browser, long version, string name = "operator", Guid? reference = null)
    {
        var command = new EvidenceRequest(reference ?? Guid.Parse(EvidenceId), version, Guid.NewGuid());
        await SeedProofAsync(app, name, "cases.evidence", command.OperationId, $"case:{CaseId}:evidence:{version}:{command.Reference:D}");
        using var response = await browser.PostAsJsonAsync($"cases/{CaseId}/evidence-access", command);
        return response.StatusCode;
    }

    private static async Task SeedProofAsync(OperatorHost app, string name, string grant, Guid operation, string intent)
    {
        await using var connection = new NpgsqlConnection(app.Owner);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.operator_proof(session_id,operation_id,grant_name,intent_hash,expires)
            SELECT s.id,$1,$2,$3,now()+interval '1 minute' FROM admin.session s
            JOIN admin.operator_account o ON o.id=s.operator_id WHERE s.revoked IS NULL AND o.name=$4
            """;
        cmd.Parameters.AddWithValue(operation);
        cmd.Parameters.AddWithValue(grant);
        cmd.Parameters.AddWithValue(OperatorContext.IntentHash(intent));
        cmd.Parameters.AddWithValue(name);
        await cmd.ExecuteNonQueryAsync();
    }
}
