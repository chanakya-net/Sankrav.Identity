using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed partial class OidcProtocolPruningHostedService(
    IOidcTokenPruner pruner,
    IOptions<OidcServerOptions> options,
    ILogger<OidcProtocolPruningHostedService> logger) : BackgroundService
{
    private const int MaxChunksPerSweep = 10;

    [LoggerMessage(Level = LogLevel.Warning, Message = "OIDC protocol entry pruning sweep failed.")]
    private static partial void LogPruningFailed(ILogger logger, Exception ex);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var interval = TimeSpan.FromSeconds(Math.Max(5, options.Value.PruningIntervalSeconds));
            await Task.Delay(interval, stoppingToken);
            await RunSweepAsync(stoppingToken);
        }
    }

    public async Task<int> RunSweepAsync(CancellationToken cancellationToken)
    {
        var batchSize = Math.Clamp(options.Value.PruningBatchSize, 1, 2000);
        var total = 0;
        try
        {
            for (var chunk = 0; chunk < MaxChunksPerSweep && !cancellationToken.IsCancellationRequested; chunk++)
            {
                var deleted = await pruner.PruneExpiredChunkAsync(batchSize, cancellationToken);
                total += deleted;
                if (deleted < batchSize)
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return total;
        }
        catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException)
        {
            LogPruningFailed(logger, ex);
        }

        return total;
    }
}

public sealed class RegistryNotificationHub
{
    private Func<CancellationToken, Task>? _onKeyRegistryChanged;
    private Action? _onEventKeyRegistryChanged;

    public void RegisterKeyChangeHandler(Func<CancellationToken, Task> handler) =>
        _onKeyRegistryChanged = handler;

    public void RegisterEventKeyChangeHandler(Action handler) =>
        _onEventKeyRegistryChanged = handler;

    public async Task NotifyKeyChangeAsync(CancellationToken cancellationToken)
    {
        if (_onKeyRegistryChanged is { } handler)
        {
            await handler(cancellationToken);
        }
    }

    public void NotifyEventKeyChange() => _onEventKeyRegistryChanged?.Invoke();
}

public sealed partial class ClientRegistryNotificationListener(
    Func<NpgsqlDataSource> databaseFactory,
    IClientRegistryReader registry,
    ClientSecretCache secretCache,
    RegistryNotificationHub hub,
    IOptions<OidcServerOptions> options,
    ILogger<ClientRegistryNotificationListener> logger) : BackgroundService
{
    [LoggerMessage(Level = LogLevel.Warning, Message = "Registry LISTEN connection interrupted; retrying.")]
    private static partial void LogListenInterrupted(ILogger logger, Exception ex);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.EnableRegistryNotifications)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await ListenOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException)
            {
                LogListenInterrupted(logger, ex);
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
            }
        }
    }

    private async Task ListenOnceAsync(CancellationToken stoppingToken)
    {
        await using var conn = await databaseFactory().OpenConnectionAsync(stoppingToken);
        conn.Notification += (_, args) =>
        {
            if (string.Equals(args.Channel, "identity_client_registry_changed", StringComparison.Ordinal))
            {
                secretCache.Clear();
                _ = registry.RefreshAsync(stoppingToken);
            }
            else if (string.Equals(args.Channel, SigningKeyManager.KeyRegistryChangedChannel, StringComparison.Ordinal))
            {
                _ = hub.NotifyKeyChangeAsync(CancellationToken.None);
            }
            else if (string.Equals(args.Channel, EventOutboxSql.EventKeyChangedChannel, StringComparison.Ordinal))
            {
                hub.NotifyEventKeyChange();
            }
        };

        await using (var cmd = new NpgsqlCommand(
            "LISTEN identity_client_registry_changed; LISTEN identity_key_registry_changed; "
            + "LISTEN identity_event_key_registry_changed;",
            conn))
        {
            await cmd.ExecuteNonQueryAsync(stoppingToken);
        }

        // Catch up on any key or client changes missed before LISTEN was (re-)established.
        secretCache.Clear();
        await registry.RefreshAsync(stoppingToken);
        await hub.NotifyKeyChangeAsync(stoppingToken);
        hub.NotifyEventKeyChange();

        while (!stoppingToken.IsCancellationRequested)
        {
            await conn.WaitAsync(stoppingToken);
        }
    }
}
