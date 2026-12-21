using Azure.Core;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Migrations;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class EntraDatabaseLoginTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task MigrationCommands_RunWithATokenAndNoStoredPassword()
    {
        var (connectionString, token) = await CreateEmptyDatabaseAsync();
        await using var context = IdentityDbContextFactory.CreateDbContext(connectionString, token);

        await context.Database.MigrateAsync();
        await KeyRegistryCliOperations.EnsureBootstrapKeyIfEmptyAsync(context, "kid-token-login");

        Assert.Empty(await context.Database.GetPendingMigrationsAsync());
        Assert.StartsWith(
            "job:identity_deployer@",
            await DatabaseOperations.ResolveAuthenticatedCliActorAsync(context),
            StringComparison.Ordinal);
        Assert.Equal(0, await KeyRegistryCliOperations.ListKeysAsync(context));
        Assert.All(token.Scopes, scope => Assert.Equal("https://ossrdbms-aad.database.windows.net/.default", scope));
    }

    [Fact]
    public async Task RuntimeDataSource_ConnectsWithATokenAndNoStoredPassword()
    {
        var (connectionString, token) = await CreateEmptyDatabaseAsync();
        var builder = new NpgsqlDataSourceBuilder(connectionString);
        EntraDatabaseLogin.Enable(builder, token);
        await using var dataSource = builder.Build();

        await using var command = dataSource.CreateCommand("SELECT current_user::text");

        Assert.Equal("identity_deployer", await command.ExecuteScalarAsync());
    }

    private async Task<(string ConnectionString, FixedTokenCredential Token)> CreateEmptyDatabaseAsync()
    {
        var name = $"entra_{Guid.NewGuid():N}";
        await using var admin = NpgsqlDataSource.Create(fixture.AdminConnectionString);
        await using var create = admin.CreateCommand($"CREATE DATABASE \"{name}\" OWNER identity_deployer");
        await create.ExecuteNonQueryAsync();
        var target = new NpgsqlConnectionStringBuilder(fixture.AdminConnectionString)
        {
            Database = name,
            Username = "identity_deployer",
            Password = null,
        };
        return (target.ConnectionString, new FixedTokenCredential("test-deployer-pw"));
    }

    /// <summary>PostgreSQL receives an Entra token in the password field, so the role's password stands in for one here.</summary>
    private sealed class FixedTokenCredential(string token) : TokenCredential
    {
        public List<string> Scopes { get; } = [];

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Scopes.AddRange(requestContext.Scopes);
            return new AccessToken(token, DateTimeOffset.UtcNow.AddHours(1));
        }

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}
