using System.Security.Cryptography;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Services;

public sealed class KeyRingWarmupHostedService(
    IDataProtectionProvider dataProtectionProvider,
    SecretStoreKeyMaterialProvider keyMaterialProvider,
    IOptions<SecretStoreOptions> secretOptions,
    KeyRingHealthProbe keyRingProbe,
    KeyMaterialHealthProbe keyMaterialProbe,
    CachedDiscoveryDocumentService discoveryDocumentService,
    IServiceScopeFactory scopeFactory) : IHostedService
{
    private const string Purpose = "Sankrav.Identity.KeyRing.ReadinessProbe";
    private const string ProbePayload = "keyring-probe-v1";

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await VerifyPersistedKeysDecryptAsync(cancellationToken);
        VerifyKeyRing();
        await VerifyKeyMaterialAsync(cancellationToken);
        discoveryDocumentService.Invalidate();
        IdentityTelemetry.DeploymentMarkersCounter.Add(1);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private async Task VerifyPersistedKeysDecryptAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var dbContext = scope.ServiceProvider.GetService<IdentityDbContext>();
            if (dbContext is null)
            {
                return;
            }

            var xmlEntries = await dbContext.DataProtectionKeys
                .AsNoTracking()
                .Select(k => k.Xml)
                .ToListAsync(cancellationToken);

            var decryptor = new SecretStoreXmlDecryptor(scope.ServiceProvider);
            foreach (var xml in xmlEntries)
            {
                if (string.IsNullOrWhiteSpace(xml))
                {
                    continue;
                }

                var doc = XElement.Parse(xml);
                foreach (var encrypted in doc.Descendants("encryptedSecret"))
                {
                    _ = decryptor.Decrypt(encrypted);
                }
            }
        }
        catch (CryptographicException)
        {
            keyRingProbe.RecordDecryptionFailure();
        }
        catch (FormatException)
        {
            keyRingProbe.RecordDecryptionFailure();
        }
        catch (System.Xml.XmlException)
        {
            keyRingProbe.RecordDecryptionFailure();
        }
        catch (Npgsql.NpgsqlException)
        {
            keyRingProbe.MarkUnhealthy();
        }
    }

    private void VerifyKeyRing()
    {
        if (keyRingProbe.HasDecryptionFailure)
        {
            keyRingProbe.MarkUnhealthy();
            return;
        }

        try
        {
            var protector = dataProtectionProvider.CreateProtector(Purpose);
            var protectedPayload = protector.Protect(ProbePayload);
            var roundTripped = protector.Unprotect(protectedPayload);
            if (!keyRingProbe.HasDecryptionFailure
                && string.Equals(roundTripped, ProbePayload, StringComparison.Ordinal))
            {
                keyRingProbe.MarkHealthy();
            }
            else
            {
                keyRingProbe.MarkUnhealthy();
            }
        }
        catch (CryptographicException)
        {
            keyRingProbe.MarkUnhealthy();
        }
        catch (InvalidOperationException)
        {
            keyRingProbe.MarkUnhealthy();
        }
    }

    private async Task VerifyKeyMaterialAsync(CancellationToken cancellationToken)
    {
        var settings = secretOptions.Value;
        var signingKey = await keyMaterialProvider.LoadSigningKeyAsync(
            settings.ActiveSigningKeyId,
            cancellationToken);
        var encryptionKey = await keyMaterialProvider.LoadEncryptionKeyAsync(
            settings.ActiveEncryptionKeyId,
            cancellationToken);

        if (!signingKey.IsError && !encryptionKey.IsError)
        {
            keyMaterialProbe.MarkHealthy();
        }
        else
        {
            keyMaterialProbe.MarkUnhealthy();
        }
    }
}
