using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Sankrav.Identity.Integration.Tests;

/// <summary>
/// Single authoritative query budget table for Stage 2 operations (Spec 13.4 / PM1).
/// Every operation's executed command count is asserted against this table.
/// </summary>
public static class QueryBudgets
{
    public const int KeyRingRefresh = 1;
    public const int Liveness = 0;
    public const int Discovery = 0;
    public const int ReadinessUncached = 1;
    public const int ReadinessCached = 0;
    public const int DeliverySinkSend = 1;
    public const int DeliverySinkList = 1;
    public const int SeedBatchTotal = 4; // 1 batch per entity type (switches, keys, clients, accounts)
    public const int FeatureSwitchList = 1;
    public const int FeatureSwitchUpdate = 2; // 1 read + 1 batched write (switch + audit)
    public const int OidcJwks = 0;
    public const int OidcAuthorizeNoCookie = 0;
    public const int OidcAuthorizeWithCookie = 2; // 1 cookie+account read + 1 batched auth/code write
    public const int OidcCodeRedemption = 2; // 1 joined read + 1 conditional consume+bind write
    public const int OidcCodeReplay = 2; // 1 joined read + 1 set-based revoke+audit write
    public const int OidcDisabledClient = 0; // served from bounded registry cache
    public const int OidcRegistrySeedBatch = 1; // 1 set-based batch upsert
    public const int OidcPruningChunk = 1; // 1 bounded chunk delete

    public static void AssertWithinBudget(string operationName, int actualCount, int maxBudget)
    {
        if (actualCount > maxBudget)
        {
            throw new QueryBudgetExceededException(
                $"Operation '{operationName}' executed {actualCount} database commands, exceeding budget {maxBudget}.");
        }
    }
}

public sealed class QueryBudgetExceededException(string message) : Exception(message);

public sealed class QueryCountInterceptor : DbCommandInterceptor
{
    private int _count;

    public int Count => Volatile.Read(ref _count);

    public void Reset() => Interlocked.Exchange(ref _count, 0);

    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result)
    {
        Interlocked.Increment(ref _count);
        return result;
    }

    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _count);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<object> ScalarExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result)
    {
        Interlocked.Increment(ref _count);
        return result;
    }

    public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result,
        CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _count);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result)
    {
        Interlocked.Increment(ref _count);
        return result;
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _count);
        return ValueTask.FromResult(result);
    }
}
