using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Worker.Unit.Tests;

public sealed class EventDeliveryWorkerServiceTests
{
    [Fact]
    public void SignalWake_CoalescesMultipleSignalsSafely()
    {
        using var services = new ServiceCollection().BuildServiceProvider();
        using var worker = new EventDeliveryWorkerService(
            services,
            Options.Create(new SessionsEventsOptions()),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);

        worker.SignalWake();
        worker.SignalWake();
        worker.SignalWake();
        Assert.Equal(0, worker.ProcessedCount);
    }

    [Fact]
    public async Task ExecuteAsync_HandlesMissingDependenciesAndShutsDownCleanly()
    {
        using var services = new ServiceCollection().BuildServiceProvider();
        using var worker = new EventDeliveryWorkerService(
            services,
            Options.Create(new SessionsEventsOptions { FallbackPollSeconds = 1, CleanupIntervalSeconds = 5 }),
            TimeProvider.System,
            NullLogger<EventDeliveryWorkerService>.Instance);

        using var cts = new CancellationTokenSource();
        await worker.StartAsync(cts.Token);
        await Task.Delay(150);
        worker.SignalWake();
        await Task.Delay(100);
        await cts.CancelAsync();
        await worker.StopAsync(CancellationToken.None);
        Assert.Equal(0, worker.ProcessedCount);
    }
}
