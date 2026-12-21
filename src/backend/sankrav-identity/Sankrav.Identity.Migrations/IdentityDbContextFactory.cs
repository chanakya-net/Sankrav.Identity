using Azure.Core;
using Azure.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations;

public sealed class IdentityDbContextFactory : IDesignTimeDbContextFactory<IdentityDbContext>
{
    public IdentityDbContext CreateDbContext(string[] args) =>
        CreateDbContext(allowDesignTimeFallback: true);

    public static IdentityDbContext CreateDbContext(bool allowDesignTimeFallback)
    {
        var connectionString = DatabaseOperations.ResolveConnectionString(allowDesignTimeFallback);
        var useEntra = bool.TryParse(
            Environment.GetEnvironmentVariable("IdentityPlatform__UseEntraDatabaseAuth"),
            out var configured) && configured;
        return CreateDbContext(connectionString, useEntra ? new DefaultAzureCredential() : null);
    }

    internal static IdentityDbContext CreateDbContext(string connectionString, TokenCredential? credential)
    {
        var dataSource = new NpgsqlDataSourceBuilder(connectionString);
        if (credential is not null)
        {
            EntraDatabaseLogin.Enable(dataSource, credential);
        }

        var builder = new DbContextOptionsBuilder<IdentityDbContext>();
        builder.UseNpgsql(
            dataSource.Build(),
            npgsql => npgsql.MigrationsAssembly(typeof(IdentityDbContextFactory).Assembly.FullName));
        builder.UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking);
        return new IdentityDbContext(builder.Options);
    }

    /// <summary>Opens the context's database separately, with the same login (password or current Entra token).</summary>
    internal static NpgsqlDataSource CreateSeparateDataSource(IdentityDbContext dbContext)
    {
        var connection = (NpgsqlConnection)dbContext.Database.GetDbConnection();
        using var copy = connection.CloneWith(dbContext.Database.GetConnectionString()!);
        return NpgsqlDataSource.Create(copy.ConnectionString);
    }
}
