namespace Sankrav.Identity.Client;

// One bounded refresh per cache. Cancellation belongs to the waiting caller, not to shared discovery/key traffic.
internal sealed class RefreshCache<T>(TimeProvider clock, Func<Task<RefreshValue<T>>> load) where T : class
{
    private readonly Lock _gate = new();
    private RefreshValue<T>? _current;
    private Task<RefreshValue<T>>? _refresh;
    private DateTimeOffset _cooldownUntil;

    internal async Task<T> GetAsync(Func<T, bool> contains, CancellationToken ct)
    {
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
                if (clock.GetUtcNow() < _cooldownUntil)
                {
                    throw new IdentityClientException(cached is not null && cached.ExpiresAt > clock.GetUtcNow()
                        ? "unknown_key" : "unavailable");
                }
                _refresh = Task.Run(RefreshAsync);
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
        try
        {
            var next = await load();
            Volatile.Write(ref _current, next);
            return next;
        }
        finally
        {
            lock (_gate)
            {
                _cooldownUntil = clock.GetUtcNow().AddSeconds(5);
                _refresh = null;
            }
        }
    }
}

internal sealed record RefreshValue<T>(T Value, DateTimeOffset ExpiresAt) where T : class;
