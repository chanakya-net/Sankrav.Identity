using Npgsql;
using Sankrav.Identity.Migrations;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ReplicaCleanupTests(SharedPostgresFixture fixture)
{
    private static readonly string[] Running = ["host-new", "worker-new"];

    [Fact]
    public async Task ReplacedCopies_AreForgottenAndRecorded()
    {
        await using var host = await CreateSutAsync();
        await ObserveAsync(host.Owner, "now()-interval '2 minutes'", "now()-interval '2 minutes'");

        Assert.Equal(0, await RetireAsync(host.Owner, Running));

        Assert.Equal("host-new,worker-new", await ReadAsync(
            host.Owner, "SELECT string_agg(instance,',' ORDER BY instance) FROM identity_registry_observations"));
        Assert.Equal("worker-new", await ReadAsync(host.Owner, "SELECT string_agg(instance,',') FROM identity_delivery_observation"));
        Assert.Equal("2", await ReadAsync(
            host.Owner,
            "SELECT count(*)::text FROM identity_publication_history WHERE outcome='replica.retired' AND detail LIKE '%-old job:%'"));
    }

    [Theory]
    [InlineData("now()", "now()-interval '2 minutes'")]
    [InlineData("now()-interval '2 minutes'", "now()")]
    public async Task CopyThatStillReports_IsKept(string observed, string delivered)
    {
        await using var host = await CreateSutAsync();
        await ObserveAsync(host.Owner, observed, delivered);

        Assert.Equal(1, await RetireAsync(host.Owner, Running));

        Assert.Equal("1", await ReadAsync(
            host.Owner, "SELECT count(*)::text FROM identity_registry_observations WHERE instance='worker-old'"));
    }

    [Theory]
    [InlineData("host-new", "worker-mistyped")]
    [InlineData("host-new")]
    public async Task IncompleteListOfRunningCopies_RemovesNothing(params string[] running)
    {
        await using var host = await CreateSutAsync();
        await ObserveAsync(host.Owner, "now()-interval '2 minutes'", "now()-interval '2 minutes'");

        Assert.NotEqual(0, await RetireAsync(host.Owner, running));

        Assert.Equal("4", await ReadAsync(host.Owner, "SELECT count(*)::text FROM identity_registry_observations"));
    }

    private Task<OperatorAdminTests.OperatorHost> CreateSutAsync() => new OperatorAdminTests(fixture).CreateSutAsync();

    private static async Task<int> RetireAsync(string owner, string[] running)
    {
        await using var context = IdentityDbContextFactory.CreateDbContext(owner, credential: null);
        return await ReplicaCliOperations.RetireAsync(context, running, attempts: 1);
    }

    private static async Task ObserveAsync(string owner, string oldObserved, string oldDelivered)
    {
        await using var database = NpgsqlDataSource.Create(owner);
        await using var command = database.CreateCommand($"""
            DELETE FROM identity_delivery_observation;
            DELETE FROM identity_registry_observations;
            INSERT INTO identity_registry_observations(kind,instance,generation,observed_at) VALUES
              ('host','host-new',0,now()), ('worker','worker-new',0,now()),
              ('host','host-old',0,{oldObserved}), ('worker','worker-old',0,{oldObserved});
            INSERT INTO identity_delivery_observation(instance,version,observed_at) VALUES
              ('worker-new',1,now()), ('worker-old',1,{oldDelivered});
            """);
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<string?> ReadAsync(string owner, string sql)
    {
        await using var database = NpgsqlDataSource.Create(owner);
        await using var command = database.CreateCommand(sql);
        return await command.ExecuteScalarAsync() as string;
    }
}
