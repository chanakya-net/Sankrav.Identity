using Npgsql;
using Sankrav.Identity.Migrations;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PublisherDeploymentTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task RepeatedDeployment_GivesPublisherItsAccessAndNothingMore()
    {
        await using var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await using var publisher = await CreateSutAsync(host.Owner);
        await using (var context = IdentityDbContextFactory.CreateDbContext(host.Owner, credential: null))
        {
            await DatabaseOperations.ApplyAdminSchemaAsync(context);
            await DatabaseOperations.ApplyPublisherGrantsAsync(context);
            await DatabaseOperations.ApplyAdminSchemaAsync(context);
            await DatabaseOperations.ApplyPublisherGrantsAsync(context);
        }

        await using var allowed = publisher.CreateCommand("""
            SELECT count(*) FROM identity_registry_generation, admin.operator_account;
            UPDATE admin.server_request SET origin_ips=origin_ips WHERE false;
            """);
        await allowed.ExecuteNonQueryAsync();
        await using var refused = publisher.CreateCommand("UPDATE admin.operator_account SET state='active'");
        var error = await Assert.ThrowsAsync<PostgresException>(() => refused.ExecuteNonQueryAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, error.SqlState);
    }

    private async Task<NpgsqlDataSource> CreateSutAsync(string owner)
    {
        var connection = new NpgsqlConnectionStringBuilder(fixture.AdminConnectionString);
        await using (var administrator = NpgsqlDataSource.Create(connection.ConnectionString))
        await using (var command = administrator.CreateCommand("""
            DO $$ BEGIN
              IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='identity_publisher') THEN
                CREATE ROLE identity_publisher LOGIN PASSWORD 'publisher-test-only';
              END IF;
            END $$;
            """))
        {
            await command.ExecuteNonQueryAsync();
        }

        connection.Database = new NpgsqlConnectionStringBuilder(owner).Database;
        connection.Username = "identity_publisher";
        connection.Password = "publisher-test-only";
        return NpgsqlDataSource.Create(connection.ConnectionString);
    }
}
