using Microsoft.Extensions.Options;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading.Channels;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Sankrav.Identity.Application.Features.Health;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Services;

public sealed class KeyRingWarmupHostedService(
    IDataProtectionProvider dataProtectionProvider,
    ServerCredentials credentials,
    KeyRingHealthProbe keyRingProbe,
    KeyMaterialHealthProbe keyMaterialProbe,
    ReadinessCache readiness,
    IServiceScopeFactory scopeFactory) : BackgroundService
{
    private const string Purpose = "Sankrav.Identity.KeyRing.ReadinessProbe";
    private const string ProbePayload = "keyring-probe-v1";
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly Channel<TimeSpan> _signals = Channel.CreateBounded<TimeSpan>(1);
    private CredentialRefreshSchedule _schedule = null!;
    private IOptionsMonitor<SecretStoreOptions> _settings = null!;
    private string? _verifiedMaster;
    private bool Unhealthy => !keyRingProbe.IsHealthy || !keyMaterialProbe.IsHealthy || credentials.NeedsFastRetry;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await using (var scope = scopeFactory.CreateAsyncScope())
        {
            var services = scope.ServiceProvider;
            _schedule = new CredentialRefreshSchedule(services.GetRequiredService<IOptions<CredentialRefreshOptions>>().Value);
            _settings = services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>();
            services.GetService<RegistryNotificationHub>()?.RegisterKeyChangeHandler(_ =>
            {
                _signals.Writer.TryWrite(_clock.Elapsed);
                return Task.CompletedTask;
            });
        }

        await RefreshAsync(CredentialCheck.Full, "startup", cancellationToken);
        IdentityTelemetry.DeploymentMarkersCounter.Add(1);
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var subscription = _settings.OnChange((_, _) => _signals.Writer.TryWrite(_clock.Elapsed));
        while (!stoppingToken.IsCancellationRequested)
        {
            var wait = _schedule.Wait(_clock.Elapsed);
            if (wait > TimeSpan.Zero)
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeout.CancelAfter(wait);
                try
                {
                    await _signals.Reader.WaitToReadAsync(timeout.Token);
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                {
                    // Wake at the next deadline or check for a runtime health failure.
                }
            }

            var notified = _signals.Reader.TryRead(out var signal);
            var now = _clock.Elapsed;
            if (notified)
            {
                IdentityTelemetry.RegistrySignalDelay.Record((now - signal).TotalMilliseconds);
            }

            var unhealthy = Unhealthy;
            var check = _schedule.Due(now, notified, unhealthy || MasterChanged());
            if (check != CredentialCheck.None)
            {
                await RefreshAsync(check, notified ? "notification" : unhealthy ? "retry" : "scheduled", stoppingToken);
            }
        }
    }

    private bool MasterChanged()
    {
        try
        {
            return _settings.CurrentValue.ActiveDataProtectionKeyId != _verifiedMaster;
        }
        catch (OptionsValidationException)
        {
            return true;
        }
    }

    private async Task RefreshAsync(CredentialCheck check, string trigger, CancellationToken token)
    {
        var started = _clock.Elapsed;
        var previous = (keyRingProbe.IsHealthy, keyMaterialProbe.IsHealthy);
        try
        {
            await credentials.RefreshAsync(check, token);
            if (check == CredentialCheck.Full)
            {
                var active = _settings.CurrentValue.ActiveDataProtectionKeyId;
                await using var scope = scopeFactory.CreateAsyncScope();
                var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
                await VerifyPersistedKeysAsync(db, scope.ServiceProvider, token);
                keyRingProbe.ResetFailures();
                var protector = dataProtectionProvider.CreateProtector(Purpose);
                if (protector.Unprotect(protector.Protect(ProbePayload)) != ProbePayload)
                {
                    throw new CryptographicException("Key ring verification failed.");
                }

                _verifiedMaster = active;
                keyRingProbe.MarkHealthy();
            }
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or System.Xml.XmlException
            or Npgsql.NpgsqlException or DbUpdateException or InvalidOperationException or IOException
            or Azure.Identity.AuthenticationFailedException or TimeoutException or ArgumentException or OptionsValidationException
            || SecretTransport.IsUnavailable(ex, token))
        {
            keyRingProbe.MarkUnhealthy();
        }

        if (previous != (keyRingProbe.IsHealthy, keyMaterialProbe.IsHealthy))
        {
            readiness.Invalidate();
        }

        var completed = _clock.Elapsed;
        var healthy = !Unhealthy;
        _schedule.Record(check, started, completed, healthy);
        IdentityTelemetry.CredentialChecks.Add(1, new("trigger", trigger), new("check", check.ToString()), new("healthy", healthy));
        if (_schedule.LastFull is { } lastFull)
        {
            IdentityTelemetry.CredentialCheckInterval.Record((completed - lastFull).TotalSeconds);
        }
    }

    public static async Task VerifyPersistedKeysAsync(IdentityDbContext db, IServiceProvider services, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(db);
        var entries = await db.DataProtectionKeys.AsNoTracking().Select(k => k.Xml).ToListAsync(token);
        var encryptedKeys = new List<XElement>(entries.Count);
        foreach (var xml in entries)
        {
            var doc = XElement.Parse(xml ?? throw new CryptographicException("Empty key."));
            if (doc.Name.LocalName == "revocation")
            {
                continue;
            }

            var encrypted = doc.Descendants("encryptedSecret").Single();
            if (doc.Descendants("masterKey").Any())
            {
                throw new CryptographicException("Unencrypted key.");
            }

            encryptedKeys.Add(encrypted);
        }

        var decryptor = new SecretStoreXmlDecryptor(services);
        await decryptor.VerifyKeyRingAsync(encryptedKeys, token);
    }
}
