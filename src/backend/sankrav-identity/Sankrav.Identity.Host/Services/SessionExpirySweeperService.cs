using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Events;

namespace Sankrav.Identity.Host.Services;

public sealed class SessionExpirySweeperService(
    IServiceProvider services,
    IOptions<SessionsEventsOptions> options,
    ILogger<SessionExpirySweeperService> logger) : BackgroundService
{
    private static readonly Action<ILogger, string, Exception?> LogSweepFailed =
        LoggerMessage.Define<string>(
            LogLevel.Warning,
            new EventId(2020, "SessionExpirySweepFailed"),
            "Session expiry sweep failed with {Reason}. Will retry.");

    public async Task<int> DrainDueSessionsAsync(CancellationToken cancellationToken)
    {
        var totalExpired = 0;
        const int maxChunksPerWake = 50;

        for (var chunk = 0; chunk < maxChunksPerWake && !cancellationToken.IsCancellationRequested; chunk++)
        {
            using var scope = services.CreateScope();
            var sweeper = scope.ServiceProvider.GetRequiredService<ISessionExpirySweeper>();
            var result = await sweeper.ExpireDueSessionsAsync(cancellationToken);
            if (result.IsError)
            {
                LogSweepFailed(logger, result.FirstError.Code, null);
                break;
            }

            if (result.Value == 0)
            {
                break;
            }

            totalExpired += result.Value;
        }

        return totalExpired;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(5, options.Value.SessionExpirySweepIntervalSeconds));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                _ = await DrainDueSessionsAsync(stoppingToken);
                await Task.Delay(interval, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is InvalidOperationException or TimeoutException)
            {
                LogSweepFailed(logger, ex.GetType().Name, null);
                await Task.Delay(interval, stoppingToken);
            }
        }
    }
}
