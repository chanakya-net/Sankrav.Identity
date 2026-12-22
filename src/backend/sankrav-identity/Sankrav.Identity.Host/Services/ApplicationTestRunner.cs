using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Host.Services;

/// <summary>Finishes built-in application tests and closes their temporary accounts, also after a restart.</summary>
public sealed partial class ApplicationTestRunner(
    IServiceProvider services,
    ILogger<ApplicationTestRunner> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Application test progress failed with {Reason}. Will retry.")]
    private static partial void LogFailed(ILogger logger, string reason);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await using var scope = services.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<IApplicationTests>().AdvanceAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException or TimeoutException)
            {
                LogFailed(logger, ex.GetType().Name);
            }
        }
    }
}
