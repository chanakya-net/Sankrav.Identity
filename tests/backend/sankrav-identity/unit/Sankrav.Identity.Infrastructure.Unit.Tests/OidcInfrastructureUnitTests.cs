using ErrorOr;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Oidc;
using Serilog.Events;
using Serilog.Parsing;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class OidcInfrastructureUnitTests
{
    [Fact]
    public async Task ClientSecretCache_VerifiesRotatedKeysConstantTimeAndInvalidatesOnRotation()
    {
        var provider = Substitute.For<IServiceCredentialProvider>();
        var version = 1L;
        provider.RotationVersion.Returns(_ => version);
        provider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web-v1", Arg.Any<CancellationToken>())
            .Returns("secret-v1-alpha");
        provider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web-v2", Arg.Any<CancellationToken>())
            .Returns("secret-v2-beta");
        provider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "missing", Arg.Any<CancellationToken>())
            .Returns(Errors.KeyCustody.CredentialNotFound);

        using var cache = new ClientSecretCache(
            provider,
            Options.Create(new OidcServerOptions { ClientCacheTtlSeconds = 30 }),
            TimeProvider.System);
        Assert.False(await cache.VerifyAsync([], "anything", default));
        Assert.False(await cache.VerifyAsync(["stub-web-v1"], "", default));
        Assert.True(await cache.VerifyAsync(["missing", "stub-web-v1", "stub-web-v2"], "secret-v2-beta", default));
        Assert.True(await cache.VerifyAsync(["stub-web-v1", "stub-web-v2"], "secret-v1-alpha", default));
        Assert.False(await cache.VerifyAsync(["stub-web-v1", "stub-web-v2"], "wrong-secret", default));

        // Cached: secret store was read only once per key reference.
        await provider.Received(1)
            .GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web-v1", Arg.Any<CancellationToken>());

        // Rotation bumps version and invalidates cached secret.
        version = 2L;
        provider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web-v1", Arg.Any<CancellationToken>())
            .Returns("secret-v1-rotated");
        Assert.False(await cache.VerifyAsync(["stub-web-v1"], "secret-v1-alpha", default));
        Assert.True(await cache.VerifyAsync(["stub-web-v1"], "secret-v1-rotated", default));

        cache.Clear();
        Assert.True(await cache.VerifyAsync(["stub-web-v1"], "secret-v1-rotated", default));

        // Transient secret-store outage + wrong secret must NOT evict the cached good secret within max stale window.
        var fakeClock = new MutableClock(DateTimeOffset.UtcNow);
        using var resilientCache = new ClientSecretCache(
            provider,
            Options.Create(new OidcServerOptions { ClientCacheTtlSeconds = 30 }),
            fakeClock);
        Assert.True(await resilientCache.VerifyAsync(["stub-web-v1"], "secret-v1-rotated", default));
        fakeClock.Advance(TimeSpan.FromSeconds(5));
        provider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web-v1", Arg.Any<CancellationToken>())
            .Returns(Errors.Platform.SecretStoreUnavailable);
        Assert.False(await resilientCache.VerifyAsync(["stub-web-v1"], "wrong-during-outage", default));
        Assert.True(await resilientCache.VerifyAsync(["stub-web-v1"], "secret-v1-rotated", default));

        // After the 5-minute max outage stale window, expired outage cache must evict.
        fakeClock.Advance(TimeSpan.FromMinutes(6));
        Assert.False(await resilientCache.VerifyAsync(["stub-web-v1"], "secret-v1-rotated", default));

        // VaultAccessDenied (403 / disabled secret in Key Vault) MUST evict immediately.
        fakeClock.Advance(TimeSpan.FromSeconds(2));
        provider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web-v1", Arg.Any<CancellationToken>())
            .Returns("secret-v1-active");
        Assert.True(await resilientCache.VerifyAsync(["stub-web-v1"], "secret-v1-active", default));
        fakeClock.Advance(TimeSpan.FromSeconds(35));
        provider.GetCredentialAsync(ServiceCredentialPurpose.CodeRedemption, "stub-web-v1", Arg.Any<CancellationToken>())
            .Returns(Errors.KeyCustody.VaultAccessDenied);
        Assert.False(await resilientCache.VerifyAsync(["stub-web-v1"], "secret-v1-active", default));
    }

    private sealed class MutableClock(DateTimeOffset current) : TimeProvider
    {
        private DateTimeOffset _now = current;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    [Fact]
    public void LogEventRedactor_MasksOidcCodesVerifiersTokensAndCallbackQueries()
    {
        var redactor = new LogEventRedactor(maskPersonalData: true);
        var logEvent = new LogEvent(
            DateTimeOffset.UtcNow,
            LogEventLevel.Information,
            null,
            new MessageTemplateParser().Parse("Token exchange {CodeVerifier} {AuthorizationCode} {IdToken} {Message}"),
            [
                new LogEventProperty("CodeVerifier", new ScalarValue("verifier-secret-12345678901234567890")),
                new LogEventProperty("AuthorizationCode", new ScalarValue("code-secret-xyz")),
                new LogEventProperty("IdToken", new ScalarValue("eyJhbGciOiJSUzI1NiJ9.payload.sig")),
                new LogEventProperty(
                    "Message",
                    new ScalarValue("callback https://stub.sankrav.test/cb?code=rawcode123&state=s1 code_verifier=rawverifier999")),
            ]);

        var redacted = redactor.Redact(logEvent);
        foreach (var pair in redacted.Properties)
        {
            var rendered = pair.Value.ToString();
            Assert.DoesNotContain("verifier-secret", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain("code-secret", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain("eyJhbGciOiJSUzI1NiJ9", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain("rawcode123", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain("rawverifier999", rendered, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ProtocolPruningHostedService_SweepsBoundedChunksAndHandlesTransientDbErrors()
    {
        var pruner = Substitute.For<IOidcTokenPruner>();
        pruner.PruneExpiredChunkAsync(100, Arg.Any<CancellationToken>())
            .Returns(100, 42);
        using var service = new OidcProtocolPruningHostedService(
            pruner,
            Options.Create(new OidcServerOptions { PruningBatchSize = 100 }),
            NullLogger<OidcProtocolPruningHostedService>.Instance);

        var total = await service.RunSweepAsync(CancellationToken.None);
        Assert.Equal(142, total);
        await pruner.Received(2).PruneExpiredChunkAsync(100, Arg.Any<CancellationToken>());

        pruner.PruneExpiredChunkAsync(100, Arg.Any<CancellationToken>())
            .Throws(new NpgsqlException("transient"));
        Assert.Equal(0, await service.RunSweepAsync(CancellationToken.None));
    }

    [Fact]
    public async Task RegistryNotificationHub_DispatchesRegisteredKeyHandler()
    {
        var hub = new RegistryNotificationHub();
        var called = 0;
        hub.RegisterKeyChangeHandler(_ =>
        {
            called++;
            return Task.CompletedTask;
        });

        await hub.NotifyKeyChangeAsync(CancellationToken.None);
        Assert.Equal(1, called);
    }

    [Fact]
    public async Task ClientSecretCache_CoalescesConcurrentWrongSecrets_AndAppliesCooldownToFailedReads()
    {
        var clock = new MutableClock(DateTimeOffset.UtcNow);
        var provider = new CountingSecretProvider("good-secret");
        using var cache = new ClientSecretCache(
            provider,
            Options.Create(new OidcServerOptions { ClientCacheTtlSeconds = 30 }),
            clock);

        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(1, provider.CallCount);

        // Advance past 1s cooldown and fire 200 concurrent wrong secrets -> single-flight coalesces to 1 vault read.
        clock.Advance(TimeSpan.FromSeconds(2));
        var wrongBurst = await Task.WhenAll(Enumerable.Range(0, 200)
            .Select(_ => cache.VerifyAsync(["stub-web"], "wrong-secret", default).AsTask()));
        Assert.All(wrongBurst, Assert.False);
        Assert.Equal(2, provider.CallCount);

        // Disable/deny secret in vault, advance past cooldown, and fire 200 concurrent wrong secrets -> 1 read + cooldown.
        provider.NextError = Errors.KeyCustody.VaultAccessDenied;
        clock.Advance(TimeSpan.FromSeconds(2));
        var deniedBurst = await Task.WhenAll(Enumerable.Range(0, 200)
            .Select(_ => cache.VerifyAsync(["stub-web"], "wrong-secret", default).AsTask()));
        Assert.All(deniedBurst, Assert.False);
        Assert.Equal(3, provider.CallCount);

        // Immediate retry within 1s cooldown does NOT hit vault and rejects old secret immediately.
        clock.Advance(TimeSpan.FromMilliseconds(500));
        Assert.False(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(3, provider.CallCount);

        // Transient outage preserves valid cached secret within 5m while still coalescing wrong-secret bursts.
        provider.NextError = null;
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(4, provider.CallCount);

        provider.NextError = Errors.Platform.SecretStoreUnavailable;
        clock.Advance(TimeSpan.FromSeconds(2));
        var outageBurst = await Task.WhenAll(Enumerable.Range(0, 200)
            .Select(_ => cache.VerifyAsync(["stub-web"], "wrong-secret", default).AsTask()));
        Assert.All(outageBurst, Assert.False);
        Assert.Equal(5, provider.CallCount);

        // Failed wrong-secret reload must NOT shorten the cached secret's remaining 30s TTL:
        // advancing past the 1s cooldown still serves the good secret from cache with 0 vault reads.
        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(5, provider.CallCount);

        // Once the original 30s TTL expires during an outage, a refresh is attempted once and stale value is kept
        // for the 15s outage retry interval before attempting another vault read.
        clock.Advance(TimeSpan.FromSeconds(25));
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(6, provider.CallCount);

        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(6, provider.CallCount);

        clock.Advance(TimeSpan.FromSeconds(6));
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(7, provider.CallCount);
    }

    [Fact]
    public async Task ClientSecretCache_BoundsHangingVaultRefreshAndServesCachedSecretForRetryWindow()
    {
        var clock = new MutableClock(DateTimeOffset.UtcNow);
        var provider = new CountingSecretProvider("good-secret");
        using var cache = new ClientSecretCache(
            provider,
            Options.Create(new OidcServerOptions { ClientCacheTtlSeconds = 30 }),
            clock);

        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(1, provider.CallCount);

        // Simulate a hanging Key Vault after the normal 30s cache TTL expires.
        provider.HangUntilCancelled = true;
        clock.Advance(TimeSpan.FromSeconds(35));

        var started = System.Diagnostics.Stopwatch.StartNew();
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        started.Stop();
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5), $"Refresh waited {started.Elapsed}.");
        Assert.Equal(2, provider.CallCount);

        // Subsequent requests within the 15s outage retry interval succeed immediately without hitting the vault.
        clock.Advance(TimeSpan.FromSeconds(5));
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        clock.Advance(TimeSpan.FromSeconds(5));
        Assert.True(await cache.VerifyAsync(["stub-web"], "good-secret", default));
        Assert.Equal(2, provider.CallCount);

        // Caller cancellation still propagates instead of being masked as a vault timeout.
        clock.Advance(TimeSpan.FromSeconds(10));
        using var callerCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            cache.VerifyAsync(["stub-web"], "good-secret", callerCts.Token).AsTask());
    }

    private sealed class CountingSecretProvider(string value) : IServiceCredentialProvider
    {
        private int _calls;

        public int CallCount => Volatile.Read(ref _calls);
        public Error? NextError { get; set; }
        public bool HangUntilCancelled { get; set; }
        public long RotationVersion => 1;

        public async Task<ErrorOr<string>> GetCredentialAsync(
            ServiceCredentialPurpose purpose,
            string scope,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            if (HangUntilCancelled)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            await Task.Delay(5, cancellationToken);
            return NextError is { } err ? err : value;
        }

        public Task<ErrorOr<Success>> RotateCredentialAsync(
            ServiceCredentialPurpose purpose,
            string scope,
            string newValue,
            CancellationToken cancellationToken) =>
            Task.FromResult<ErrorOr<Success>>(Result.Success);
    }
}
