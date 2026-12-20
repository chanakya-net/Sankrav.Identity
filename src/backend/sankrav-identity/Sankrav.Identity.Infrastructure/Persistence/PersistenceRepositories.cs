using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Persistence;

public sealed class EfUnitOfWork(IdentityDbContext dbContext) : IUnitOfWork
{
    public Task<int> SaveChangesAsync(CancellationToken cancellationToken) =>
        dbContext.SaveChangesAsync(cancellationToken);

    public bool IsConcurrencyConflict(Exception exception) =>
        exception is DbUpdateConcurrencyException
        || exception is DbUpdateException { InnerException: PostgresException error }
            && error.SqlState == PostgresErrorCodes.UniqueViolation
            && error.ConstraintName == "ux_mandatory_mfa_requires_enrollment";

    public bool IsWriteFailure(Exception exception) =>
        exception is DbUpdateException or PostgresException;
}

public sealed class FeatureSwitchRepository(IdentityDbContext dbContext) : IFeatureSwitchRepository
{
    private static readonly Func<IdentityDbContext, string, CancellationToken, Task<bool>> Enabled =
        EF.CompileAsyncQuery((IdentityDbContext db, string name, CancellationToken token) =>
            db.FeatureSwitches.AsNoTracking().Any(row => row.Name == name && row.Enabled));

    public Task<bool> IsEnabledAsync(string name, CancellationToken cancellationToken) =>
        Enabled(dbContext, name, cancellationToken);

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

public sealed class DatabaseReadinessProbe(Func<IdentityDbContext> getContext) : IDatabaseReadinessProbe
{
    // Checks presence of the required migration (not exact latest equality) so forward-compatible
    // schema N+1 migrations keep release N healthy during deploy and rollback (Stage 2 seq diagram 2).
    public const string MigrationPresentSql =
        "SELECT EXISTS(SELECT 1 FROM public.\"__EFMigrationsHistory\" WHERE \"MigrationId\" = {0}) AS \"Value\"";

    public async Task<DatabaseSchemaProbeResult> CheckAsync(
        string? expectedMigrationId,
        CancellationToken cancellationToken)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(expectedMigrationId))
            {
                return new DatabaseSchemaProbeResult(Connected: true, ExpectedMigrationPresent: false);
            }

            var present = await getContext().Database
                .SqlQueryRaw<bool>(MigrationPresentSql, expectedMigrationId.Trim())
                .SingleAsync(cancellationToken);
            return new DatabaseSchemaProbeResult(Connected: true, ExpectedMigrationPresent: present);
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UndefinedTable)
        {
            return new DatabaseSchemaProbeResult(Connected: true, ExpectedMigrationPresent: false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new DatabaseSchemaProbeResult(Connected: false, ExpectedMigrationPresent: false);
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
