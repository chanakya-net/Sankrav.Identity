using System.Text;
using ErrorOr;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Host.Services;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class EventJwksCacheTests
{
    private sealed class FakeEventKeyManager(IReadOnlyList<string> jwks) : IEventSigningKeyManager
    {
        public int FetchCount { get; private set; }
        public IReadOnlyList<string> CurrentJwks { get; set; } = jwks;

        public Task<IReadOnlyList<EventKeyRecord>> ListKeysAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<EventKeyRecord>>([]);

        public Task<ErrorOr<EventKeyRecord>> RegisterNextKeyAsync(
            string keyId, string publicJwkJson, string actor, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<ErrorOr<EventKeyRecord>> PromoteNextKeyAsync(
            string keyId, string actor, bool force, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<ErrorOr<EventKeyRecord>> RetirePreviousKeyAsync(
            string keyId, string actor, bool force, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<ErrorOr<EventKeyRecord>> DenyKeyAsync(
            string keyId, string? replacementKeyId, string actor, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<string>> GetPublishedPublicJwksAsync(CancellationToken cancellationToken)
        {
            FetchCount++;
            return Task.FromResult(CurrentJwks);
        }
    }

    [Fact]
    public async Task EventJwksCache_CachesSerializedBytesCapsAtThreeKeysAndReloadsOnInvalidate()
    {
        var keys = new[]
        {
            "{\"kty\":\"RSA\",\"kid\":\"k1\"}",
            "{\"kty\":\"RSA\",\"kid\":\"k2\"}",
            "{\"kty\":\"RSA\",\"kid\":\"k3\"}",
            "{\"kty\":\"RSA\",\"kid\":\"k4\"}",
        };
        var manager = new FakeEventKeyManager(keys);
        using var cache = new EventJwksCache(manager, TimeProvider.System);

        var first = Encoding.UTF8.GetString((await cache.GetJwksBytesAsync(default)).Span);
        var second = Encoding.UTF8.GetString((await cache.GetJwksBytesAsync(default)).Span);
        Assert.Equal(1, manager.FetchCount);
        Assert.Equal(first, second);
        Assert.Contains("\"k1\"", first, StringComparison.Ordinal);
        Assert.Contains("\"k3\"", first, StringComparison.Ordinal);
        Assert.DoesNotContain("\"k4\"", first, StringComparison.Ordinal);

        manager.CurrentJwks = ["{\"kty\":\"RSA\",\"kid\":\"k5\"}"];
        cache.Invalidate();
        var refreshed = Encoding.UTF8.GetString((await cache.GetJwksBytesAsync(default)).Span);
        Assert.Equal(2, manager.FetchCount);
        Assert.Contains("\"k5\"", refreshed, StringComparison.Ordinal);
        Assert.DoesNotContain("\"k1\"", refreshed, StringComparison.Ordinal);
    }
}
