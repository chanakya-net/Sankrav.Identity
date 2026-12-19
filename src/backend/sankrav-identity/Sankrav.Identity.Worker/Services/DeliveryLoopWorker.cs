using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Infrastructure.Delivery;

namespace Sankrav.Identity.Worker.Services;

public sealed class DeliveryLoopWorker(
    IServiceScopeFactory scopeFactory,
    TimeProvider clock,
    IOptions<DeliveryOptions> deliveryOptions,
    ILogger<DeliveryLoopWorker> logger) : BackgroundService
{
    private static readonly Action<ILogger, int, Exception?> LogBatchProcessed =
        LoggerMessage.Define<int>(
            LogLevel.Information,
            new EventId(2001, "WorkerDeliveryBatchProcessed"),
            "Worker processed {Count} pending outbound delivery messages.");

    private static readonly Action<ILogger, string, Exception?> LogPollFailed =
        LoggerMessage.Define<string>(
            LogLevel.Warning,
            new EventId(2002, "WorkerDeliveryPollFailed"),
            "Worker delivery poll failed with {ExceptionType}. Will retry.");

    private readonly TimeSpan _pollInterval = TimeSpan.FromMilliseconds(
        Math.Max(10, deliveryOptions.Value.PollIntervalMs));
    private long _processedCount;

    public long ProcessedCount => Interlocked.Read(ref _processedCount);
    private long _heartbeatTicks;
    public DateTimeOffset? LastHeartbeatUtc => Interlocked.Read(ref _heartbeatTicks) is > 0 and var ticks
        ? new DateTimeOffset(ticks, TimeSpan.Zero)
        : null;

    public async Task<int> RunSinglePollAsync(CancellationToken cancellationToken)
    {
        Interlocked.Exchange(ref _heartbeatTicks, clock.GetUtcNow().UtcTicks);
        await using var scope = scopeFactory.CreateAsyncScope();
        var count = 0;
        foreach (var processor in scope.ServiceProvider.GetServices<IDeliveryOutboxProcessor>())
        {
            count += await processor.ProcessPendingBatchAsync(batchSize: 50, cancellationToken);
        }

        if (count > 0)
        {
            Interlocked.Add(ref _processedCount, count);
            LogBatchProcessed(logger, count, null);
        }

        return count;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_pollInterval);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunSinglePollAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (OperationCanceledException ex)
            {
                LogPollFailed(logger, ex.GetType().Name, null);
            }
            catch (DbUpdateException ex)
            {
                LogPollFailed(logger, ex.GetType().Name, null);
            }
            catch (NpgsqlException ex)
            {
                LogPollFailed(logger, ex.GetType().Name, null);
            }
            catch (InvalidOperationException ex)
            {
                LogPollFailed(logger, ex.GetType().Name, null);
            }
            catch (HttpRequestException ex)
            {
                LogPollFailed(logger, ex.GetType().Name, null);
            }
            catch (IOException ex)
            {
                LogPollFailed(logger, ex.GetType().Name, null);
            }
            catch (TimeoutException ex)
            {
                LogPollFailed(logger, ex.GetType().Name, null);
            }

            if (!await timer.WaitForNextTickAsync(stoppingToken))
            {
                break;
            }
        }
    }
}
