using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ErrorOr;
using Npgsql;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Events;

public sealed record OutboxEventRow(
    Guid Id,
    string Product,
    long StreamPosition,
    Guid Actor,
    string EventType,
    DateTimeOffset OccurredAtUtc,
    int PayloadVersion,
    string PayloadJson,
    short Priority,
    string? OriginProduct,
    string? LogoutScope,
    string? LogoutSid,
    int Attempts,
    string[]? LogoutClientIds = null,
    bool EventAlreadyDelivered = false,
    string[]? LogoutDeliveredClientIds = null);

public sealed class EventSigningMaterial(string keyId, RSA rsa) : IDisposable
{
    private int _refCount = 1;

    public string KeyId { get; } = keyId;
    public RSA Rsa { get; } = rsa;

    public ErrorOr<EventSigningLease>? TryAcquireLeaseResult()
    {
        while (true)
        {
            var current = Volatile.Read(ref _refCount);
            if (current <= 0)
            {
                return null;
            }

            if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
            {
                return (ErrorOr<EventSigningLease>)new EventSigningLease(this);
            }
        }
    }

    public EventSigningLease? TryAcquireLease()
    {
        while (true)
        {
            var current = Volatile.Read(ref _refCount);
            if (current <= 0)
            {
                return null;
            }

            if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
            {
                return new EventSigningLease(this);
            }
        }
    }

    public void Release()
    {
        if (Interlocked.Decrement(ref _refCount) == 0)
        {
            Rsa.Dispose();
        }
    }

    public void Dispose() => Release();
}

public sealed class EventSigningLease(EventSigningMaterial material) : IDisposable
{
    private int _disposed;

    public EventSigningMaterial Material { get; } = material;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Material.Release();
        }
    }
}

public sealed record DeliverySignRequest(
    string Issuer,
    string Audience,
    IReadOnlyList<OutboxEventRow> Events,
    DateTimeOffset NowUtc,
    int LifetimeSeconds);

public sealed record LogoutTokenSignRequest(
    string Issuer,
    string ClientId,
    string? SessionId,
    string? Subject,
    string Jti,
    DateTimeOffset NowUtc,
    int LifetimeSeconds);

public sealed class EventEnvelopeSigner
{
    private const string EventTokenType = "sankrav-events+jwt";
    private const string LogoutTokenType = "logout+jwt";

    public static ErrorOr<string> SignDelivery(
        DeliverySignRequest request,
        EventSigningMaterial signingKey)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(signingKey);
        var events = request.Events;
        if (string.IsNullOrWhiteSpace(request.Issuer)
            || string.IsNullOrWhiteSpace(request.Audience)
            || events is null
            || events.Count == 0
            || events.Count > Profile.DeliveryLimit)
        {
            return Errors.Events.InvalidRequest;
        }

        for (var i = 0; i < events.Count; i++)
        {
            if (Encoding.UTF8.GetByteCount(events[i].PayloadJson) > Profile.PayloadBytes)
            {
                return Errors.Events.PayloadTooLarge;
            }
        }

        var iat = request.NowUtc.ToUnixTimeSeconds();
        var exp = iat + Math.Clamp(request.LifetimeSeconds, 30, 300);

        var headerBuffer = new ArrayBufferWriter<byte>(128);
        WriteHeader(headerBuffer, EventTokenType, signingKey.KeyId);
        var payloadBuffer = new ArrayBufferWriter<byte>(Math.Min(65_536, 256 + (events.Count * 256)));
        using (var writer = new Utf8JsonWriter(payloadBuffer))
        {
            writer.WriteStartObject();
            writer.WriteString("iss", request.Issuer);
            writer.WriteString("aud", request.Audience);
            writer.WriteNumber("iat", iat);
            writer.WriteNumber("exp", exp);
            writer.WriteStartArray("events");
            for (var i = 0; i < events.Count; i++)
            {
                var ev = events[i];
                writer.WriteStartObject();
                writer.WriteString("id", ev.Id);
                writer.WriteNumber("position", ev.StreamPosition);
                writer.WriteNumber("occurredAt", ev.OccurredAtUtc.ToUnixTimeSeconds());
                writer.WriteString("sub", ev.Actor);
                writer.WriteString("type", ev.EventType);
                writer.WriteNumber("payloadVersion", ev.PayloadVersion);
                writer.WritePropertyName("payload");
                writer.WriteRawValue(ev.PayloadJson, skipInputValidation: true);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return SignCompactJws(headerBuffer.WrittenSpan, payloadBuffer.WrittenSpan, signingKey.Rsa);
    }

    public static ErrorOr<string> SignLogoutToken(
        LogoutTokenSignRequest request,
        EventSigningMaterial signingKey)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(signingKey);
        if (string.IsNullOrWhiteSpace(request.Issuer)
            || string.IsNullOrWhiteSpace(request.ClientId)
            || string.IsNullOrWhiteSpace(request.Jti)
            || (string.IsNullOrWhiteSpace(request.SessionId) && string.IsNullOrWhiteSpace(request.Subject)))
        {
            return Errors.Events.InvalidRequest;
        }

        var iat = request.NowUtc.ToUnixTimeSeconds();
        var exp = iat + Math.Clamp(request.LifetimeSeconds, 30, 300);
        var headerBuffer = new ArrayBufferWriter<byte>(128);
        WriteHeader(headerBuffer, LogoutTokenType, signingKey.KeyId);

        var payloadBuffer = new ArrayBufferWriter<byte>(384);
        using (var writer = new Utf8JsonWriter(payloadBuffer))
        {
            writer.WriteStartObject();
            writer.WriteString("iss", request.Issuer);
            writer.WriteString("aud", request.ClientId);
            writer.WriteNumber("iat", iat);
            writer.WriteNumber("exp", exp);
            writer.WriteString("jti", request.Jti);
            writer.WritePropertyName("events");
            writer.WriteStartObject();
            writer.WriteStartObject(Profile.LogoutEvent);
            writer.WriteEndObject();
            writer.WriteEndObject();
            if (!string.IsNullOrWhiteSpace(request.SessionId))
            {
                writer.WriteString("sid", request.SessionId);
            }

            if (!string.IsNullOrWhiteSpace(request.Subject))
            {
                writer.WriteString("sub", request.Subject);
            }

            writer.WriteEndObject();
        }

        return SignCompactJws(headerBuffer.WrittenSpan, payloadBuffer.WrittenSpan, signingKey.Rsa);
    }

    private static void WriteHeader(ArrayBufferWriter<byte> buffer, string typ, string kid)
    {
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        writer.WriteString("alg", "RS256");
        writer.WriteString("kid", kid);
        writer.WriteString("typ", typ);
        writer.WriteEndObject();
    }

    private static ErrorOr<string> SignCompactJws(ReadOnlySpan<byte> headerUtf8, ReadOnlySpan<byte> payloadUtf8, RSA rsa)
    {
        var headerLen = Base64Url.GetEncodedLength(headerUtf8.Length);
        var payloadLen = Base64Url.GetEncodedLength(payloadUtf8.Length);
        var maxSigBytes = (rsa.KeySize + 7) / 8;
        var maxSigLen = Base64Url.GetEncodedLength(maxSigBytes);
        var totalMax = headerLen + 1 + payloadLen + 1 + maxSigLen;

        var rented = ArrayPool<byte>.Shared.Rent(totalMax);
        var sigBuf = ArrayPool<byte>.Shared.Rent(maxSigBytes);
        try
        {
            var span = rented.AsSpan();
            var hWritten = Base64Url.EncodeToUtf8(headerUtf8, span);
            span[hWritten] = (byte)'.';
            var pWritten = Base64Url.EncodeToUtf8(payloadUtf8, span[(hWritten + 1)..]);
            var signingLen = hWritten + 1 + pWritten;
            if (!rsa.TrySignData(span[..signingLen], sigBuf, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, out var sigWritten))
            {
                throw new CryptographicException("Failed to sign event envelope.");
            }

            span[signingLen] = (byte)'.';
            var sWritten = Base64Url.EncodeToUtf8(sigBuf.AsSpan(0, sigWritten), span[(signingLen + 1)..]);
            return Encoding.ASCII.GetString(span[..(signingLen + 1 + sWritten)]);
        }
        catch (Exception ex) when (SecretTransport.IsUnavailable(ex, CancellationToken.None) || SecretTransport.IsVaultFailure(ex))
        {
            // Key Vault makes the signature, so an outage can surface here; the batch stays queued and is retried.
            return Errors.Events.SigningKeyUnavailable;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
            ArrayPool<byte>.Shared.Return(sigBuf, clearArray: true);
        }
    }
}

public sealed class WorkerEventSigningKeyCache(
    NpgsqlDataSource database,
    SecretStoreKeyMaterialProvider keyProvider,
    TimeProvider clock) : IDisposable
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(30);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private EventSigningMaterial? _cached;
    private long _expiresAtUtcTicks;
    private long _generation;

    public void Invalidate()
    {
        Interlocked.Increment(ref _generation);
        Interlocked.Exchange(ref _expiresAtUtcTicks, 0);
    }

    public async Task<ErrorOr<EventSigningLease>> GetActiveKeyAsync(CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var current = Volatile.Read(ref _cached);
        if (current is not null && now.UtcTicks < Interlocked.Read(ref _expiresAtUtcTicks)
            && current.TryAcquireLeaseResult() is { } fastLease)
        {
            return fastLease;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            now = clock.GetUtcNow();
            if (_cached is not null && now.UtcTicks < Interlocked.Read(ref _expiresAtUtcTicks)
                && _cached.TryAcquireLeaseResult() is { } cachedLease)
            {
                return cachedLease;
            }

            var loadGen = Interlocked.Read(ref _generation);
            const string sql = "SELECT key_id FROM public.identity_event_key_references WHERE state = 'Current' LIMIT 1";
            await using var cmd = database.CreateCommand(sql);
            var activeKeyId = await cmd.ExecuteScalarAsync(cancellationToken) as string;
            if (string.IsNullOrWhiteSpace(activeKeyId))
            {
                ClearCached();
                return Errors.Events.SigningKeyUnavailable;
            }

            var expiryTicks = Interlocked.Read(ref _generation) == loadGen ? now.Add(CacheTtl).UtcTicks : 0;
            if (_cached is not null
                && string.Equals(_cached.KeyId, activeKeyId, StringComparison.Ordinal)
                && _cached.TryAcquireLeaseResult() is { } sameLease)
            {
                Interlocked.Exchange(ref _expiresAtUtcTicks, expiryTicks);
                return sameLease;
            }

            var loaded = await keyProvider.LoadEventSigningRsaAsync(activeKeyId, cancellationToken);
            if (loaded.IsError)
            {
                ClearCached();
                return Errors.Events.SigningKeyUnavailable;
            }

            var next = new EventSigningMaterial(activeKeyId, loaded.Value);
            var lease = next.TryAcquireLease()!;
            var previous = Interlocked.Exchange(ref _cached, next);
            expiryTicks = Interlocked.Read(ref _generation) == loadGen ? now.Add(CacheTtl).UtcTicks : 0;
            Interlocked.Exchange(ref _expiresAtUtcTicks, expiryTicks);
            previous?.Release();
            return lease;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.SigningKeyUnavailable;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        ClearCached();
        _gate.Dispose();
    }

    private void ClearCached()
    {
        var prev = Interlocked.Exchange(ref _cached, null);
        Interlocked.Exchange(ref _expiresAtUtcTicks, 0);
        prev?.Release();
    }
}
