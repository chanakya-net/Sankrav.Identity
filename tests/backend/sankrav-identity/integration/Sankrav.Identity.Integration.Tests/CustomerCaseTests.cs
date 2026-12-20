using Npgsql;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Infrastructure.Cases;
using static Sankrav.Identity.Integration.Tests.Stage6StatusAndSignalsIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class CustomerCaseTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task DuplicateSubmissionCreatesOneCaseAndOnlyOwnerCanWithdraw()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var alice = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var bob = Guid.Parse("20000000-0000-0000-0000-000000000002");
        var aliceCookie = await SeedCustomerSessionAsync(db.DeployerConnectionString, alice, "case-alice");
        var bobCookie = await SeedCustomerSessionAsync(db.DeployerConnectionString, bob, "case-bob");
        await using var dataSource = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        var sut = new CustomerCases(dataSource, TimeProvider.System);
        var results = await Task.WhenAll(
            sut.SubmitAsync(aliceCookie, "closure", default),
            sut.SubmitAsync(aliceCookie, "closure", default));
        Assert.All(results, accepted => Assert.True(accepted));
        var item = Assert.Single(await sut.ReadAsync(alice, default));
        Assert.Equal("pending", item.State);
        Assert.Empty(await sut.ReadAsync(bob, default));
        Assert.False(await sut.WithdrawAsync(bobCookie, item.Id, item.Version, default));
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT count(*) FROM identity_case_dependencies WHERE case_id=$1 AND product='retail' AND status='Pending'
            """;
        cmd.Parameters.AddWithValue(item.Id);
        Assert.Equal(1L, await cmd.ExecuteScalarAsync());
        Assert.True(await sut.WithdrawAsync(aliceCookie, item.Id, item.Version, default));
        Assert.Empty(await sut.ReadAsync(alice, default));
    }

    [Fact]
    public async Task StaleRecoveryMarkerIsRetiredAndNewReviewedRequestCanBeSubmitted()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var alice = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH changed AS (
                UPDATE "AspNetUsers" SET "TwoFactorEnabled"=true,security_revision=3,"SecurityStamp"=gen_random_uuid()::text
                WHERE "Id"=$1 RETURNING "Id"
            ), reviewed AS (
                INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
                SELECT gen_random_uuid(),"Id",'lost_factor','enrollment_required',1,now(),now() FROM changed
                RETURNING id,actor
            )
            INSERT INTO identity_mfa_recovery_requirements(actor,case_id,security_revision,activated_at)
            SELECT actor,id,2,now() FROM reviewed
            """;
        cmd.Parameters.AddWithValue(alice);
        await cmd.ExecuteNonQueryAsync();
        await using var database = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        var cases = new CustomerCases(database, TimeProvider.System);
        Assert.False(await cases.RequiresRecoveryEnrollmentAsync(alice, 3, default));
        await cases.SubmitPendingRecoveryAsync(alice, 3, default);
        var current = Assert.Single(await cases.ReadAsync(alice, default));
        Assert.Equal("pending", current.State);
        cmd.CommandText = """
            SELECT EXISTS (SELECT 1 FROM identity_cases WHERE actor=$1 AND state='withdrawn')
                AND NOT EXISTS (SELECT 1 FROM identity_mfa_recovery_requirements WHERE actor=$1)
            """;
        Assert.True((bool)(await cmd.ExecuteScalarAsync())!);
        await cases.SubmitPendingRecoveryAsync(alice, 3, default);
        Assert.Equal(current, Assert.Single(await cases.ReadAsync(alice, default)));
    }

    private static async Task<AuthenticatedCookieState> SeedCustomerSessionAsync(string cs, Guid actor, string sid)
    {
        await SeedSessionAndBindingAsync(cs, new(actor, sid, "retail-web-local", "retail", 1));
        return new AuthenticatedCookieState(actor, sid, DateTimeOffset.UtcNow, ["password"], 1, true);
    }
}
