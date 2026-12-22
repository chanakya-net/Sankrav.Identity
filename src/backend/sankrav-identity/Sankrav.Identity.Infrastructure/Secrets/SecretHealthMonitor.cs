using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Features.Health;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class SecretHealthMonitor(
    ISecretStore store,
    KeyRingHealthProbe ring,
    IOptions<IdentityPlatformOptions> platform,
    ReadinessCache cache) : BackgroundService, ISecretStoreHealth
{
    // Every sign-in uses the keys already in memory. A failed check repeats soon, so the service recovers without waiting an hour.
    private static readonly TimeSpan Interval = TimeSpan.FromHours(1);
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(5);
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
            await Task.Delay(_healthy ? Interval : RetryInterval, stoppingToken);
            await CheckAsync(stoppingToken);
        }
    }

    private async Task CheckAsync(CancellationToken token)
    {
        bool healthy;
        var previousRing = ring.IsHealthy;
        try
        {
            healthy = await store.IsHealthyAsync(token);
            if (healthy && platform.Value.RequireKeyRing && previousRing && !await ring.CheckRuntimeHealthAsync(token))
            {
                ring.MarkUnhealthy();
            }
        }
        catch (OptionsValidationException)
        {
            ring.MarkUnhealthy();
            healthy = false;
        }
        catch (Exception ex) when (SecretTransport.IsUnavailable(ex, token) || ex is UnauthorizedAccessException)
        {
            healthy = false;
        }

        if (_healthy != healthy || previousRing != ring.IsHealthy)
        {
            _healthy = healthy;
            cache.Invalidate();
        }
    }
}
