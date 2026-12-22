using System.Xml.Linq;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Migrations;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OperatorKeyRingTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task LoginKeys_SurviveARestartAndARepeatedDeployment()
    {
        await using var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await using var database = NpgsqlDataSource.Create(host.Runtime);
        var key = XElement.Parse("<key id=\"one\"><value>encrypted</value></key>");
        new OperatorKeyRing(database).StoreElement(key, "key-one");

        await using (var context = IdentityDbContextFactory.CreateDbContext(host.Owner, credential: null))
        {
            await DatabaseOperations.ApplyAdminSchemaAsync(context);
        }

        Assert.Equal(key.ToString(), Assert.Single(new OperatorKeyRing(database).GetAllElements()).ToString());
    }

    [Theory]
    [InlineData("DELETE FROM admin.login_key")]
    [InlineData("UPDATE admin.login_key SET content=''")]
    public async Task Admin_CannotChangeOrRemoveALoginKey(string sql)
    {
        await using var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await using var database = NpgsqlDataSource.Create(host.Runtime);
        await using var command = database.CreateCommand(sql);

        var refused = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync());

        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, refused.SqlState);
    }
}
