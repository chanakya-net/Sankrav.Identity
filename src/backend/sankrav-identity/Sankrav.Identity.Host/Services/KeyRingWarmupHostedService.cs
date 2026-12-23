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
    private readonly Channel<(TimeSpan At, string Source)> _signals = Channel.CreateBounded<(TimeSpan, string)>(1);
    private CredentialRefreshSchedule _schedule = null!;
    private IOptionsMonitor<SecretStoreOptions> _settings = null!;
    private IDisposable? _subscription;
    private string? _verifiedMaster;
    private bool Unhealthy => !keyRingProbe.IsHealthy || !keyMaterialProbe.IsHealthy || credentials.NeedsFastRetry;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await using (var scope = scopeFactory.CreateAsyncScope())
        {
            var services = scope.ServiceProvider;
            _schedule = new CredentialRefreshSchedule(services.GetRequiredService<IOptions<CredentialRefreshOptions>>().Value);
            _settings = services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>();
            _subscription = _settings.OnChange((_, _) => _signals.Writer.TryWrite((_clock.Elapsed, "config")));
            services.GetService<RegistryNotificationHub>()?.RegisterKeyChangeHandler(_ =>
            {
                _signals.Writer.TryWrite((_clock.Elapsed, "notification"));
                return Task.CompletedTask;
            });
        }

        await RefreshAsync(CredentialCheck.Full, "startup", cancellationToken);
        IdentityTelemetry.DeploymentMarkersCounter.Add(1);
        await base.StartAsync(cancellationToken);
    }

    public override void Dispose()
    {
        Interlocked.Exchange(ref _subscription, null)?.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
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
                IdentityTelemetry.RegistrySignalDelay.Record((now - signal.At).TotalMilliseconds);
            }

            var unhealthy = Unhealthy;
            var changed = MasterChanged();
            var check = _schedule.Due(now, notified, unhealthy || changed);
            if (check != CredentialCheck.None)
            {
                var trigger = notified ? signal.Source : changed ? "config" : unhealthy ? "retry" : "scheduled";
                await RefreshAsync(check, trigger, stoppingToken);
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
        var previous = keyRingProbe.IsHealthy;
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

        if (previous != keyRingProbe.IsHealthy)
        {
            readiness.Invalidate();
        }

        var completed = _clock.Elapsed;
        var healthy = !Unhealthy;
        if (_schedule.LastFull is { } lastFull)
        {
            IdentityTelemetry.CredentialCheckInterval.Record((completed - lastFull).TotalSeconds);
        }

        _schedule.Record(check, started, completed, healthy);
        IdentityTelemetry.CredentialChecks.Add(1, new("trigger", trigger), new("check", check.ToString()), new("healthy", healthy));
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
