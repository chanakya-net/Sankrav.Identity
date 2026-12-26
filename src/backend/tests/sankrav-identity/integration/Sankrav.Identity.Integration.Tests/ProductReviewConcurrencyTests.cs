using Npgsql;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ProductReviewConcurrencyTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task IdenticalConcurrentReviewResponsesReturnCommittedReceiptWithoutDeniedAudit()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var actor = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var id = Guid.NewGuid();
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH created AS (
                INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
                VALUES ($1,$2,'closure','pending',1,now(),now()) RETURNING id
            )
            INSERT INTO identity_case_dependencies(case_id,product,status) SELECT id,'retail','Pending' FROM created
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor);
        await cmd.ExecuteNonQueryAsync();
        await using var database = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        var admission = await SignalBudgetTests.RegisterAsync(db.DeployerConnectionString);
        var service = new SignalStore(database, TimeProvider.System, admission);
        var response = new ProductReviewResponse("concurrent", actor.ToString("D"), id.ToString("D"), "Ready", 2);
        var receipts = await Task.WhenAll(Enumerable.Range(0, 10)
            .Select(_ => service.ProcessReviewAsync("retail", response, default)));
        Assert.All(receipts, receipt => Assert.True(!receipt.IsError && receipt.Value.Committed));
        cmd.CommandText = """
            SELECT (SELECT count(*) FROM identity_signal_receipts WHERE case_id=$1::text)=1
                AND (SELECT version FROM identity_cases WHERE id=$1)=2
                AND (SELECT count(*) FROM account_audit WHERE actor=$2 AND method='signal' AND outcome LIKE 'denied:%')=0
            """;
        Assert.True((bool)(await cmd.ExecuteScalarAsync())!);
        var stale = await service.ProcessReviewAsync("retail", response with { Id = "stale", Revision = 1 }, default);
        Assert.True(stale.IsError);
        cmd.CommandText = """
            SELECT count(*) FROM account_audit WHERE actor=$2 AND method='signal' AND outcome LIKE 'denied:%'
            """;
        Assert.Equal(1L, await cmd.ExecuteScalarAsync());
    }
}
