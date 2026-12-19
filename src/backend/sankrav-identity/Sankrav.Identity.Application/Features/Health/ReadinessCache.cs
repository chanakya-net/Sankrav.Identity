using Sankrav.Identity.Domain.ValueObjects;

namespace Sankrav.Identity.Application.Features.Health;

public interface ISecretStoreHealth
{
    bool IsHealthy { get; }
}

public sealed class ReadinessCache : IDisposable
{
    internal SemaphoreSlim Refresh { get; } = new(1, 1);
    public void Dispose() => Refresh.Dispose();

    private readonly Lock _gate = new();
    private ReadinessSnapshot? _cached;
    private DateTimeOffset _expiresAtUtc = DateTimeOffset.MinValue;

    public ReadinessSnapshot? TryGet(DateTimeOffset nowUtc)
    {
        lock (_gate)
        {
            if (_cached is not null && nowUtc < _expiresAtUtc)
            {
                return _cached;
            }

            return null;
        }
    }

    public void Set(ReadinessSnapshot snapshot, TimeSpan lifetime, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        lock (_gate)
        {
            _cached = snapshot;
            _expiresAtUtc = nowUtc.Add(lifetime);
        }
    }

    public void Invalidate()
    {
        lock (_gate)
        {
            _cached = null;
            _expiresAtUtc = DateTimeOffset.MinValue;
        }
    }
}
