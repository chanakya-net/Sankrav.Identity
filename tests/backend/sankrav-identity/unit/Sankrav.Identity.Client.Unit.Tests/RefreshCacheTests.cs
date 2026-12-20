namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class RefreshCacheTests
{
    [Fact]
    public async Task ValidCachedKeysBypassRefreshAndCancelledWaiterDoesNotCancelSharedLoad()
    {
        var clock = new SdkFixture.TestClock(SdkFixture.Start);
        var next = new TaskCompletionSource<RefreshValue<string[]>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var loads = 0;
        var cache = new RefreshCache<string[]>(clock, () =>
        {
            if (Interlocked.Increment(ref loads) == 1)
            {
                return Task.FromResult(new RefreshValue<string[]>(["current"], clock.GetUtcNow().AddMinutes(5)));
            }
            started.SetResult();
            return next.Task;
        });
        Assert.Equal(["current"], await cache.GetAsync(values => values.Contains("current"), default));
        clock.Advance(TimeSpan.FromSeconds(6));
        using var cancellation = new CancellationTokenSource();
        var cancelled = cache.GetAsync(values => values.Contains("new"), cancellation.Token);
        await started.Task;
        var shared = cache.GetAsync(values => values.Contains("new"), default);
        var immediate = cache.GetAsync(values => values.Contains("current"), default);
        Assert.Equal(["current"], await immediate.WaitAsync(TimeSpan.FromSeconds(1)));
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        next.SetResult(new RefreshValue<string[]>(["current", "new"], clock.GetUtcNow().AddMinutes(5)));
        Assert.Equal(["current", "new"], await shared);
        Assert.Equal(2, loads);
    }

    [Fact]
    public async Task FailureCooldownBeginsAfterSlowRefreshAndExpiredValuesNeverReturn()
    {
        var clock = new SdkFixture.TestClock(SdkFixture.Start);
        var next = new TaskCompletionSource<RefreshValue<string[]>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var loads = 0;
        var cache = new RefreshCache<string[]>(clock, () =>
        {
            if (Interlocked.Increment(ref loads) == 1)
            {
                return Task.FromResult(new RefreshValue<string[]>(["current"], clock.GetUtcNow().AddSeconds(10)));
            }
            if (loads == 2)
            {
                started.SetResult();
                return next.Task;
            }
            return Task.FromResult(new RefreshValue<string[]>(["current"], clock.GetUtcNow().AddMinutes(5)));
        });
        _ = await cache.GetAsync(_ => true, default);
        clock.Advance(TimeSpan.FromSeconds(11));
        var refresh = cache.GetAsync(_ => true, default);
        await started.Task;
        clock.Advance(TimeSpan.FromSeconds(10));
        var shared = cache.GetAsync(_ => true, default);
        next.SetException(new IdentityClientException("unavailable"));
        await Assert.ThrowsAsync<IdentityClientException>(() => refresh);
        await Assert.ThrowsAsync<IdentityClientException>(() => shared);
        await Assert.ThrowsAsync<IdentityClientException>(() => cache.GetAsync(_ => true, default));
        Assert.Equal(2, loads);
        clock.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(["current"], await cache.GetAsync(_ => true, default));
        Assert.Equal(3, loads);
    }
}
