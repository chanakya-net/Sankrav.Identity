using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OperatorEnrollmentTests(SharedPostgresFixture fixture)
{
    private static readonly WebApplicationFactoryClientOptions Options = new() { BaseAddress = new Uri("https://localhost/admin/v1/") };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IndependentHandoffsActivateOnlyAfterEnrollmentAndEnforcedDelay(bool recovery)
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        var id = Guid.NewGuid();
        await using var sut = await CreateSutAsync(host, id, recovery);
        using var issuer = sut.CreateClient(Options);
        using var reviewer = sut.CreateClient(Options);
        using var recipient = sut.CreateClient(Options);
        await RegistryAdminPolicyTests.LoginAsync(issuer, host.Credentials());
        await RegistryAdminPolicyTests.LoginAsync(reviewer, host.Credentials() with { Name = "reviewer" });
        var route = $"operator-enrollment/{id:D}/";
        var grant = recovery ? "operators.recover" : "operators.invite";
        var issue = new HandoffCommand(Guid.NewGuid(), recovery ? "recover" : "invite", "verified-principal");
        Assert.Equal(HttpStatusCode.Forbidden, (await issuer.PostAsJsonAsync(route + grant, issue)).StatusCode);
        if (recovery)
        {
            var notice = new HandoffCommand(Guid.NewGuid(), "notice", "delivery-confirmed");
            await RegistryAdminPolicyTests.ProveAsync(host, issuer, host.Credentials(), grant, notice.OperationId, notice.Intent(id));
            (await issuer.PostAsJsonAsync(route + grant, notice)).EnsureSuccessStatusCode();
            await RegistryAdminPolicyTests.ProveAsync(host, issuer, host.Credentials(), grant, issue.OperationId, issue.Intent(id));
            Assert.Equal(HttpStatusCode.Conflict, (await issuer.PostAsJsonAsync(route + grant, issue)).StatusCode);
            await host.SqlAsync("UPDATE admin.operator_recovery SET notice_at=now()-interval '25 hours'");
            issue = issue with { OperationId = Guid.NewGuid() };
        }
        await RegistryAdminPolicyTests.ProveAsync(host, issuer, host.Credentials(), grant, issue.OperationId, issue.Intent(id));
        var first = await CodeAsync(issuer, route + grant, issue);
        var replay = await issuer.PostAsJsonAsync(route + grant, issue);
        replay.EnsureSuccessStatusCode();
        Assert.DoesNotContain(first, await replay.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var approve = issue with { OperationId = Guid.NewGuid() };
        await RegistryAdminPolicyTests.ProveAsync(host, reviewer, host.Credentials() with { Name = "reviewer" },
            "roles.approve", approve.OperationId, approve.Intent(id));
        var second = await CodeAsync(reviewer, route + "roles.approve", approve);
        var codes = new EnrollmentCodes("recipient", first, second);
        await CompleteAsync(recipient, codes);
        var rows = await issuer.GetFromJsonAsync<JsonElement>(recovery ? "operator-recovery" : "operator-invitations");
        Assert.Empty(rows.GetProperty("items").EnumerateArray());
    }

    [Fact]
    public async Task ExpiredOrReplacedCodeCannotClaimSetupAndCancelledRequestCannotActivate()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        var id = Guid.NewGuid();
        await using var sut = await CreateSutAsync(host, id, false);
        using var issuer = sut.CreateClient(Options);
        using var reviewer = sut.CreateClient(Options);
        using var recipient = sut.CreateClient(Options);
        await RegistryAdminPolicyTests.LoginAsync(issuer, host.Credentials());
        var peer = host.Credentials() with { Name = "reviewer" };
        await RegistryAdminPolicyTests.LoginAsync(reviewer, peer);
        await OperatorAdminTests.StartAsync(recipient);
        var first = new HandoffCommand(Guid.NewGuid(), "invite", "verified-123");
        var next = first with { OperationId = Guid.NewGuid() };
        var second = first with { OperationId = Guid.NewGuid() };
        var path = $"operator-enrollment/{id:D}/";
        var owner = path + "operators.invite";
        var approval = path + "roles.approve";
        await RegistryAdminPolicyTests.ProveAsync(host, issuer, host.Credentials(), "operators.invite",
            first.OperationId, first.Intent(id));
        Assert.Equal(HttpStatusCode.Forbidden, (await issuer.PostAsJsonAsync(owner, first with { Reference = "other" })).StatusCode);
        var old = await CodeAsync(issuer, owner, first);
        await RegistryAdminPolicyTests.ProveAsync(host, reviewer, peer, "roles.approve", second.OperationId, second.Intent(id));
        var other = await CodeAsync(reviewer, approval, second);
        var codes = new EnrollmentCodes("recipient", old, other);
        await host.SqlAsync("UPDATE admin.operator_handoff SET expires=now()-interval '1 minute' WHERE operation_id='" +
            first.OperationId.ToString("D") + "'");
        const string start = "enrollment/start";
        Assert.Equal(HttpStatusCode.Conflict, (await recipient.PostAsJsonAsync(start, codes)).StatusCode);
        await RegistryAdminPolicyTests.ProveAsync(host, issuer, host.Credentials(), "operators.invite",
            next.OperationId, next.Intent(id));
        var fresh = await CodeAsync(issuer, owner, next);
        Assert.Equal(HttpStatusCode.Conflict, (await recipient.PostAsJsonAsync(start, codes)).StatusCode);
        var claim = await recipient.PostAsJsonAsync(start, codes with { First = fresh });
        claim.EnsureSuccessStatusCode();
        var result = await claim.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(TotpAlgorithm.TryBase32Decode(result.GetProperty("key").GetString(), out var key));
        var step = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        var finish = new EnrollmentFinish(result.GetProperty("ticket").GetString()!, "a new test password",
            TotpAlgorithm.ComputeCode(key, step));
        await host.SqlAsync("UPDATE admin.operator_invitation SET cancelled=now()");
        Assert.Equal(HttpStatusCode.Conflict, (await recipient.PostAsJsonAsync("enrollment/finish", finish)).StatusCode);
    }

    private static async Task CompleteAsync(HttpClient recipient, EnrollmentCodes codes)
    {
        const string begin = "enrollment/start";
        const string finish = "enrollment/finish";
        Assert.Equal(HttpStatusCode.Forbidden, (await recipient.PostAsJsonAsync(begin, codes)).StatusCode);
        await OperatorAdminTests.StartAsync(recipient);
        var wrong = codes with { Name = "other" };
        Assert.Equal(HttpStatusCode.Conflict, (await recipient.PostAsJsonAsync(begin, wrong)).StatusCode);
        var response = await recipient.PostAsJsonAsync(begin, codes);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(HttpStatusCode.Conflict, (await recipient.PostAsJsonAsync(begin, codes)).StatusCode);
        Assert.True(TotpAlgorithm.TryBase32Decode(result.GetProperty("key").GetString(), out var bytes));
        var command = new EnrollmentFinish(result.GetProperty("ticket").GetString()!, "new recipient password",
            TotpAlgorithm.ComputeCode(bytes, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30));
        var bad = command with { Code = "wrong!" };
        Assert.Equal(HttpStatusCode.BadRequest, (await recipient.PostAsJsonAsync(finish, bad)).StatusCode);
        (await recipient.PostAsJsonAsync(finish, command)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await recipient.PostAsJsonAsync(finish, command)).StatusCode);
        var login = new Login(codes.Name, command.Password, command.Code);
        Assert.Equal(HttpStatusCode.Unauthorized, (await recipient.PostAsJsonAsync("session/login", login)).StatusCode);
    }

    private static async Task<string> CodeAsync(HttpClient issuer, string path, HandoffCommand command)
    {
        var response = await issuer.PostAsJsonAsync(path, command);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("code").GetString()!;
    }

    internal async Task<WebApplicationFactory<AdminProgram>> CreateSutAsync(
        OperatorAdminTests.OperatorHost host, Guid id, bool recovery)
    {
        var source = new NpgsqlConnectionStringBuilder(fixture.AdminConnectionString)
        {
            Database = new NpgsqlConnectionStringBuilder(host.Owner).Database
        };
        await using var admin = new NpgsqlConnection(source.ConnectionString);
        await admin.OpenAsync();
        await using var command = admin.CreateCommand();
        command.CommandText = """
            DO $$ BEGIN
              IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='identity_enrollment') THEN
                CREATE ROLE identity_enrollment LOGIN PASSWORD 'enrollment-test-only';
              END IF;
            END $$;
            SET ROLE identity_deployer;
            """ + await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "scripts/db/enrollment.sql"));
        await command.ExecuteNonQueryAsync();
        await host.SqlAsync($"""
            INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
            VALUES(gen_random_uuid(),'recipient',gen_random_uuid(),'{(recovery ? "recovery_pending" : "invited")}',
              ARRAY[]::text[],ARRAY[]::text[]);
            """);
        var sql = recovery ? $"""
            INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret)
            SELECT id,'unused','unused' FROM admin.operator_account WHERE name='recipient';
            INSERT INTO admin.operator_recovery(id,target,target_version,proposer,proposer_version,incident_ref,
                reviewer,reviewer_version,reviewed)
            SELECT '{id:D}',o.id,o.version,p.id,p.version,'ticket',r.id,r.version,now()
            """ : $"""
            INSERT INTO admin.operator_invitation(id,operator_id,proposer,proposer_version,delivery_ref,reviewer,reviewer_version,
                reviewed,expires)
            SELECT '{id:D}',o.id,p.id,p.version,'ticket',r.id,r.version,now(),now()+interval '1 day'
            """;
        await host.SqlAsync(sql + " FROM admin.operator_account o,admin.operator_account p,admin.operator_account r " +
            "WHERE o.name='recipient' AND p.name='operator' AND r.name='reviewer'");
        source.Username = "identity_enrollment";
        source.Password = "enrollment-test-only";
        return host.WithWebHostBuilder(b => b.UseSetting("ConnectionStrings:OperatorEnrollmentDb", source.ConnectionString));
    }
}
