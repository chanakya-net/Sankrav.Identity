using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Persistence;

public sealed class EfUnitOfWork(IdentityDbContext dbContext) : IUnitOfWork
{
    public Task<int> SaveChangesAsync(CancellationToken cancellationToken) =>
        dbContext.SaveChangesAsync(cancellationToken);

    public bool IsWriteFailure(Exception exception) =>
        exception is DbUpdateException or PostgresException;
}

public sealed class FeatureSwitchRepository(IdentityDbContext dbContext) : IFeatureSwitchRepository
{
    public Task<FeatureSwitch?> FindByNameAsync(string name, CancellationToken cancellationToken) =>
        dbContext.FeatureSwitches
            .AsTracking()
            .FirstOrDefaultAsync(x => x.Name == name, cancellationToken);

    public async Task<IReadOnlyList<FeatureSwitch>> ListAsync(CancellationToken cancellationToken) =>
        await dbContext.FeatureSwitches
            .AsNoTracking()
            .OrderBy(x => x.Name)
            .ToListAsync(cancellationToken);

    public Task AddAuditAsync(FeatureSwitchAudit audit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(audit);
        dbContext.FeatureSwitchAudits.Add(audit);
        return Task.CompletedTask;
    }
}

public sealed class DatabaseReadinessProbe(IdentityDbContext dbContext) : IDatabaseReadinessProbe
{
    // Checks presence of the required migration (not exact latest equality) so forward-compatible
    // schema N+1 migrations keep release N healthy during deploy and rollback (Stage 2 seq diagram 2).
    public const string MigrationPresentSql =
        "SELECT EXISTS(SELECT 1 FROM public.\"__EFMigrationsHistory\" WHERE \"MigrationId\" = {0}) AS \"Value\"";

    public const string ConnectivityOnlySql = "SELECT true AS \"Value\"";

    public async Task<DatabaseSchemaProbeResult> CheckAsync(
        string? expectedMigrationId,
        CancellationToken cancellationToken)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(expectedMigrationId))
            {
                var ok = await dbContext.Database
                    .SqlQueryRaw<bool>(ConnectivityOnlySql)
                    .SingleAsync(cancellationToken);
                return new DatabaseSchemaProbeResult(Connected: ok, ExpectedMigrationPresent: ok);
            }

            var present = await dbContext.Database
                .SqlQueryRaw<bool>(MigrationPresentSql, expectedMigrationId.Trim())
                .SingleAsync(cancellationToken);
            return new DatabaseSchemaProbeResult(Connected: true, ExpectedMigrationPresent: present);
        }
        catch (NpgsqlException)
        {
            return new DatabaseSchemaProbeResult(Connected: false, ExpectedMigrationPresent: false);
        }
        catch (InvalidOperationException)
        {
            return new DatabaseSchemaProbeResult(Connected: false, ExpectedMigrationPresent: false);
        }
    }
}
