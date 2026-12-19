using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Features.Health;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class SecretHealthMonitor(
    ISecretStore store,
    IKeyRingHealthProbe ring,
    IOptions<IdentityPlatformOptions> platform,
    ReadinessCache cache) : BackgroundService, ISecretStoreHealth
{
    private volatile bool _healthy;
    public bool IsHealthy => _healthy;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await CheckAsync(cancellationToken);
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(_healthy ? 30 : 5), stoppingToken);
            await CheckAsync(stoppingToken);
        }
    }

    private async Task CheckAsync(CancellationToken token)
    {
        bool healthy;
        try
        {
            healthy = await store.IsHealthyAsync(token)
                && (!platform.Value.RequireKeyRing || !ring.IsHealthy || await ring.CheckRuntimeHealthAsync(token));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TimeoutException
            || (ex is OperationCanceledException && !token.IsCancellationRequested))
        {
            healthy = false;
        }

        if (_healthy != healthy)
        {
            _healthy = healthy;
            cache.Invalidate();
        }
    }
}
