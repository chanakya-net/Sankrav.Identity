using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations;

public sealed class IdentityDbContextFactory : IDesignTimeDbContextFactory<IdentityDbContext>
{
    public IdentityDbContext CreateDbContext(string[] args) =>
        CreateDbContext(allowDesignTimeFallback: true);

    public static IdentityDbContext CreateDbContext(bool allowDesignTimeFallback)
    {
        var connectionString = DatabaseOperations.ResolveConnectionString(allowDesignTimeFallback);
        var builder = new DbContextOptionsBuilder<IdentityDbContext>();
        builder.UseNpgsql(
            connectionString,
            npgsql => npgsql.MigrationsAssembly(typeof(IdentityDbContextFactory).Assembly.FullName));
        builder.UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking);
        return new IdentityDbContext(builder.Options);
    }
}
