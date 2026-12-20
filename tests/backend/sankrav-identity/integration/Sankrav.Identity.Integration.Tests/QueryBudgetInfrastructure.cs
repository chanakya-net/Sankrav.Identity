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
    public const int OidcAuthorizeNoCookie = 1; // authoritative client and policy read
    public const int OidcAuthorizeWithCookie = 3; // admission + cookie/account + batched auth/code write
    public const int OidcCodeRedemption = 4; // admission, credential gate, joined read, conditional consume/bind
    public const int OidcCodeReplay = 4; // admission and credential gate plus replay read/write
    public const int OidcDisabledClient = 2; // admission and in-flight final redemption guard
    public const int OidcRegistrySeedBatch = 1; // 1 set-based batch upsert
    public const int OidcPruningChunk = 1; // 1 bounded chunk delete
    public const int PortalSignInGet = 1; // authoritative admission context
    public const int PortalCreateGet = 1; // authoritative admission context
    public const int PortalContinueAsGet = 2; // admission + validation read carries masked identity
    public const int PortalAccountHomeGet = 2; // validation + 1 projected profile read
    public const int PortalPersonalDetailsGet = 2; // validation + 1 projected profile/contact read
    public const int PortalSecurityGet = 2; // validation + 1 projected security/alerts read
    public const int PortalDevicesGet = 2; // validation + 1 keyset sessions/bindings read
    public const int PortalMfaBeginPost = 1; // validation only, secret in protected page state
    public const int PortalMfaConfirmPost = 2; // validation + 1 atomic transaction (factor + 10 codes + rev)
    public const int PortalMfaChallengePost = 3; // Trip 1 limits+factor; Trip 2 step+session+audit
    public const int PortalRecoveryCodePost = 3; // Trip 1 limits+conditional consume; Trip 2 session+notice+audit
    public const int PortalRemoveMethodPost = 2; // validation + 1 locked conditional removal
    public const int PortalProfileUpdatePost = 2; // validation + 1 update+event+audit
    public const int PortalAddEmailStartPost = 3; // validation + 1 Stage 3 contact challenge batch
    public const int PortalAddEmailConfirmPost = 3; // validation + 1 Stage 3 contact verify transaction
    public const int PortalSignOutActionPost = 2; // validation + 1 session/everywhere command
    public const int Stage6StatusQuery = 1; // 1 compiled projected read, 0 writes (batch 1..200)
    public const int Stage6SessionValidate = 1; // 1 statement with conditional touch
    public const int Stage6SignOutHere = 1; // 1 atomic revoke + tombstone + outbox + audit
    public const int Stage6SignOutEverywhere = 1; // 1 set-based revoke + tombstones + outbox + audit
    public const int Stage6BackendTerminate = 1; // 1 caller-scoped revoke + tombstone + outbox + audit
    public const int Stage6Signal = 1; // 1 link check + idempotent receipt + mutation + audit
    public const int Stage6SnapshotPage = 1; // 1 keyset page streamed to response
    public const int Stage6WorkerDeliveryCycle = 2; // 1 SKIP LOCKED claim + 1 set-based result update
    public const int Stage6Replay = 1; // 1 set-based requeue update
    public const int Stage6CleanupChunk = 1; // 1 bounded chunk delete for tombstones & delivered outbox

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
