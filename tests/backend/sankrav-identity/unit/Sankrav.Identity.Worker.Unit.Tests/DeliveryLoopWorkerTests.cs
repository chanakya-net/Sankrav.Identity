using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using NSubstitute;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Infrastructure.Delivery;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Worker.Unit.Tests;

public sealed class DeliveryLoopWorkerTests
{
    [Fact]
    public async Task DeliveryLoopWorker_PollsOutboxProcessorAndRecoversFromTransientFailures()
    {
        var processor = Substitute.For<IDeliveryOutboxProcessor>();
        var call = 0;
        processor.ProcessPendingBatchAsync(50, Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                var current = Interlocked.Increment(ref call);
                return current switch
                {
                    1 => Task.FromResult(3),
                    2 => throw new DbUpdateException("transient save failure"),
                    3 => throw new NpgsqlException("db hiccup"),
                    4 => throw new InvalidOperationException("transient"),
                    5 => throw new HttpRequestException("sms sim unreachable"),
                    6 => throw new IOException("socket reset"),
                    7 => throw new TimeoutException("poll timeout"),
                    _ => Task.FromResult(1),
                };
            });

        var services = new ServiceCollection();
        services.AddScoped(_ => processor);
        await using var sp = services.BuildServiceProvider();

        using var worker = new DeliveryLoopWorker(
            sp.GetRequiredService<IServiceScopeFactory>(),
            TimeProvider.System,
            Options.Create(new DeliveryOptions { PollIntervalMs = 10 }),
            NullLogger<DeliveryLoopWorker>.Instance);

        using var cts = new CancellationTokenSource();
        await worker.StartAsync(cts.Token);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (worker.ProcessedCount < 4 && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        await cts.CancelAsync();
        await worker.StopAsync(CancellationToken.None);

        Assert.True(worker.ProcessedCount >= 4);
        Assert.NotNull(worker.LastHeartbeatUtc);
    }
}
