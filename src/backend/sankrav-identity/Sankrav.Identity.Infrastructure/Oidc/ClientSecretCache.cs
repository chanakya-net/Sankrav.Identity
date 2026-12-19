using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using ErrorOr;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed class ClientSecretCache(
    IServiceCredentialProvider credentials,
    IOptions<OidcServerOptions> options,
    TimeProvider clock) : IDisposable
{
    private static readonly TimeSpan ForcedRefreshCooldown = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan RefreshBudget = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan OutageRetryInterval = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MaxOutageStaleAge = TimeSpan.FromMinutes(5);

    private sealed record CachedSecret(
        string? Value,
        long Version,
        DateTimeOffset ExpiresAtUtc,
        DateTimeOffset LoadedAtUtc,
        DateTimeOffset LastAttemptAtUtc);

    private readonly ConcurrentDictionary<string, CachedSecret> _entries = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new(StringComparer.Ordinal);

    public async ValueTask<bool> VerifyAsync(
        IReadOnlyList<string> keyReferences,
        string presentedSecret,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keyReferences);
        if (keyReferences.Count == 0 || string.IsNullOrEmpty(presentedSecret))
        {
            return false;
        }

        var presentedBytes = Encoding.UTF8.GetBytes(presentedSecret);
        var currentVersion = credentials.RotationVersion;
        var now = clock.GetUtcNow();
        foreach (var keyRef in keyReferences)
        {
            var entry = await ResolveSecretAsync(keyRef, currentVersion, now, forceReload: false, cancellationToken);
            if (entry?.Value is not null && FixedEquals(entry.Value, presentedBytes))
            {
                return true;
            }

            if (entry is not null && (now - entry.LastAttemptAtUtc) >= ForcedRefreshCooldown)
            {
                var refreshed = await ResolveSecretAsync(keyRef, currentVersion, now, forceReload: true, cancellationToken);
                if (refreshed?.Value is not null && FixedEquals(refreshed.Value, presentedBytes))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public void Clear() => _entries.Clear();

    public void Dispose()
    {
        foreach (var gate in _locks.Values)
        {
            gate.Dispose();
        }

        _locks.Clear();
    }

    private static bool FixedEquals(string expected, byte[] presentedBytes) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), presentedBytes);

    private async ValueTask<CachedSecret?> ResolveSecretAsync(
        string keyRef,
        long currentVersion,
        DateTimeOffset now,
        bool forceReload,
        CancellationToken cancellationToken)
    {
        if (TryUseCached(keyRef, currentVersion, now, forceReload, out var fastHit))
        {
            return fastHit;
        }

        var gate = _locks.GetOrAdd(keyRef, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken);
        try
        {
            var lockedNow = clock.GetUtcNow();
            if (TryUseCached(keyRef, currentVersion, lockedNow, forceReload, out var lockedHit))
            {
                return lockedHit;
            }

            _entries.TryGetValue(keyRef, out var cached);
            if (cached is not null
                && cached.Version == currentVersion
                && (lockedNow - cached.LastAttemptAtUtc) < ForcedRefreshCooldown)
            {
                return cached;
            }

            return await ReloadUnderLockAsync(keyRef, currentVersion, cached, cancellationToken);
        }
        finally
        {
            gate.Release();
        }
    }

    private bool TryUseCached(
        string keyRef,
        long currentVersion,
        DateTimeOffset now,
        bool forceReload,
        out CachedSecret? cached)
    {
        if (!_entries.TryGetValue(keyRef, out cached) || cached.Version != currentVersion)
        {
            return false;
        }

        if (!forceReload && cached.ExpiresAtUtc > now)
        {
            return true;
        }

        return (now - cached.LastAttemptAtUtc) < ForcedRefreshCooldown;
    }

    private async Task<CachedSecret?> ReloadUnderLockAsync(
        string keyRef,
        long currentVersion,
        CachedSecret? cached,
        CancellationToken cancellationToken)
    {
        var hasFallback = cached?.Value is not null
            && (clock.GetUtcNow() - cached.LoadedAtUtc) <= MaxOutageStaleAge;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (hasFallback)
        {
            budget.CancelAfter(RefreshBudget);
        }

        ErrorOr<string> loaded;
        try
        {
            loaded = await credentials.GetCredentialAsync(
                ServiceCredentialPurpose.CodeRedemption,
                keyRef,
                budget.Token);
        }
        catch (OperationCanceledException) when (hasFallback && !cancellationToken.IsCancellationRequested)
        {
            loaded = Domain.Common.Errors.Errors.Platform.SecretStoreUnavailable;
        }

        var attemptedAt = clock.GetUtcNow();
        if (loaded.IsError)
        {
            if (loaded.FirstError.Code == Domain.Common.Errors.Errors.Platform.SecretStoreUnavailableCode
                && cached?.Value is not null
                && (attemptedAt - cached.LoadedAtUtc) <= MaxOutageStaleAge)
            {
                // Preserve cached secret during transient vault outage (bounded stale window) without shortening TTL.
                var minExpiry = attemptedAt.Add(OutageRetryInterval);
                var retained = cached with
                {
                    ExpiresAtUtc = cached.ExpiresAtUtc > minExpiry ? cached.ExpiresAtUtc : minExpiry,
                    LastAttemptAtUtc = attemptedAt,
                };
                _entries[keyRef] = retained;
                return retained;
            }

            // Access denied (disabled secret), not found, or stale outage expiry evicts value immediately,
            // while holding a 1s negative cooldown sentinel so repeated wrong secrets cannot flood Key Vault.
            var evicted = new CachedSecret(
                null,
                currentVersion,
                attemptedAt.Add(ForcedRefreshCooldown),
                attemptedAt,
                attemptedAt);
            _entries[keyRef] = evicted;
            return evicted;
        }

        var ttl = TimeSpan.FromSeconds(Math.Max(1, options.Value.ClientCacheTtlSeconds));
        var fresh = new CachedSecret(loaded.Value, currentVersion, attemptedAt.Add(ttl), attemptedAt, attemptedAt);
        _entries[keyRef] = fresh;
        return fresh;
    }
}
