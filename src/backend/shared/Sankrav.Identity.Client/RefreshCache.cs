namespace Sankrav.Identity.Client;

// One bounded refresh per cache. Cancellation belongs to the waiting caller, not to shared discovery/key traffic.
internal sealed class RefreshCache<T>(TimeProvider clock, Func<Task<RefreshValue<T>>> load) where T : class
{
    private readonly Lock _gate = new();
    private RefreshValue<T>? _current;
    private Task<RefreshValue<T>>? _refresh;
    private DateTimeOffset _unknownCooldownUntil;
    private DateTimeOffset _failureCooldownUntil;

    internal async Task<T> GetAsync(Func<T, bool> contains, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var cached = Volatile.Read(ref _current);
        if (Usable(cached, contains))
        {
            return cached!.Value;
        }

        Task<RefreshValue<T>> refresh;
        lock (_gate)
        {
            cached = _current;
            if (Usable(cached, contains))
            {
                return cached!.Value;
            }
            if (_refresh is null)
            {
                var now = clock.GetUtcNow();
                if (now < _failureCooldownUntil)
                {
                    throw new IdentityClientException("unavailable");
                }
                // The second gate only limits misses; an expired previously known entry (or discovery)
                // must refresh immediately regardless of the unknown-key cooldown.
                if (cached is not null && !contains(cached.Value) && now < _unknownCooldownUntil)
                {
                    throw new IdentityClientException("unknown_key");
                }
                _refresh = Task.Run(RefreshAsync);
                _ = _refresh.ContinueWith(static completed => _ = completed.Exception, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
            refresh = _refresh;
        }

        var updated = await refresh.WaitAsync(ct);
        return contains(updated.Value) ? updated.Value : throw new IdentityClientException("unknown_key");
    }

    private bool Usable(RefreshValue<T>? candidate, Func<T, bool> contains) =>
        candidate is not null && candidate.ExpiresAt > clock.GetUtcNow() && contains(candidate.Value);

    private async Task<RefreshValue<T>> RefreshAsync()
    {
        var succeeded = false;
        try
        {
            var next = await load();
            Volatile.Write(ref _current, next);
            succeeded = true;
            return next;
        }
        finally
        {
            lock (_gate)
            {
                if (succeeded)
                {
                    _unknownCooldownUntil = clock.GetUtcNow().AddSeconds(5);
                    _failureCooldownUntil = default;
                }
                else
                {
                    _failureCooldownUntil = clock.GetUtcNow().AddSeconds(5);
                }
                _refresh = null;
            }
        }
    }
}

internal sealed record RefreshValue<T>(T Value, DateTimeOffset ExpiresAt) where T : class;
