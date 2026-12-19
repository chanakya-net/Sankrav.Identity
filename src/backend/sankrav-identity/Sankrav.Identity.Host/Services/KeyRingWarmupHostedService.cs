using Microsoft.Extensions.Options;
using System.Security.Cryptography;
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

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await using (var scope = scopeFactory.CreateAsyncScope())
        {
            scope.ServiceProvider.GetService<RegistryNotificationHub>()?.RegisterKeyChangeHandler(RefreshAsync);
        }

        await RefreshAsync(cancellationToken);
        IdentityTelemetry.DeploymentMarkersCounter.Add(1);
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            for (var tick = 0; tick < 60; tick++)
            {
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
                if (!keyRingProbe.IsHealthy || !keyMaterialProbe.IsHealthy || credentials.NeedsFastRetry)
                {
                    break;
                }
            }

            await RefreshAsync(stoppingToken);
        }
    }

    private async Task RefreshAsync(CancellationToken token)
    {
        var previous = (keyRingProbe.IsHealthy, keyMaterialProbe.IsHealthy);
        try
        {
            await credentials.LoadAsync(token);
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
            await VerifyPersistedKeysAsync(db, scope.ServiceProvider, token);
            var store = scope.ServiceProvider.GetRequiredService<Application.Common.Interfaces.ISecretStore>();
            var id = scope.ServiceProvider.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>()
                .CurrentValue.ActiveDataProtectionKeyId;
            if (string.IsNullOrWhiteSpace(id))
            {
                throw new CryptographicException("Active data protection key ID is required.");
            }

            var active = await SecretStoreXmlEncryptor.LoadMasterKeyBytesAsync(store, id.Trim(), token);
            CryptographicOperations.ZeroMemory(active);
            keyRingProbe.ResetFailures();
            var protector = dataProtectionProvider.CreateProtector(Purpose);
            if (protector.Unprotect(protector.Protect(ProbePayload)) != ProbePayload)
            {
                throw new CryptographicException("Key ring verification failed.");
            }

            keyRingProbe.MarkHealthy();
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
    }

    public static async Task VerifyPersistedKeysAsync(IdentityDbContext db, IServiceProvider services, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(db);
        var entries = await db.DataProtectionKeys.AsNoTracking().Select(k => k.Xml).ToListAsync(token);
        var decryptor = new SecretStoreXmlDecryptor(services);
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

            _ = await decryptor.DecryptAsync(encrypted, token);
        }
    }
}
