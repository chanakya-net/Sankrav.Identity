using System.Buffers;
using System.Text.Json;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Oidc;

namespace Sankrav.Identity.Host.Services;

public sealed class EventJwksCache : IDisposable
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(30);
    private readonly IEventSigningKeyManager _keyManager;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private byte[]? _cachedBytes;
    private long _expiresAtUtcTicks;
    private long _generation;

    public EventJwksCache(
        IEventSigningKeyManager keyManager,
        TimeProvider clock,
        RegistryNotificationHub? notificationHub = null)
    {
        _keyManager = keyManager;
        _clock = clock;
        notificationHub?.RegisterEventKeyChangeHandler(Invalidate);
    }

    public void Invalidate()
    {
        Interlocked.Increment(ref _generation);
        Volatile.Write(ref _cachedBytes, null);
        Interlocked.Exchange(ref _expiresAtUtcTicks, 0);
    }

    public async Task<ReadOnlyMemory<byte>> GetJwksBytesAsync(CancellationToken cancellationToken)
    {
        var now = _clock.GetUtcNow();
        var cached = Volatile.Read(ref _cachedBytes);
        if (cached is not null && now.UtcTicks < Interlocked.Read(ref _expiresAtUtcTicks))
        {
            return cached;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            now = _clock.GetUtcNow();
            cached = Volatile.Read(ref _cachedBytes);
            if (cached is not null && now.UtcTicks < Interlocked.Read(ref _expiresAtUtcTicks))
            {
                return cached;
            }

            var loadGen = Interlocked.Read(ref _generation);
            var jwks = await _keyManager.GetPublishedPublicJwksAsync(cancellationToken);
            var buffer = new ArrayBufferWriter<byte>(1024);
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                writer.WriteStartArray("keys");
                for (var i = 0; i < jwks.Count && i < 3; i++)
                {
                    writer.WriteRawValue(jwks[i], skipInputValidation: true);
                }

                writer.WriteEndArray();
                writer.WriteEndObject();
            }

            var built = buffer.WrittenSpan.ToArray();
            Volatile.Write(ref _cachedBytes, built);
            var expiryTicks = Interlocked.Read(ref _generation) == loadGen ? now.Add(CacheTtl).UtcTicks : 0;
            Interlocked.Exchange(ref _expiresAtUtcTicks, expiryTicks);
            return built;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();
}
