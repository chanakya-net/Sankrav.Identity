using ErrorOr;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.ValueObjects;

namespace Sankrav.Identity.Application.Features.Health.Queries.GetReadiness;

public sealed record GetReadinessQuery;

public sealed class GetReadinessQueryHandler(
    IDatabaseReadinessProbe databaseProbe,
    ISecretStore secretStore,
    IKeyRingHealthProbe keyRingProbe,
    IKeyMaterialHealthProbe keyMaterialProbe,
    ReadinessCache cache)
{
    public async Task<ErrorOr<ReadinessSnapshot>> HandleAsync(
        GetReadinessQuery query,
        IOptions<IdentityPlatformOptions> options,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);

        var nowUtc = clock.GetUtcNow();
        var settings = options.Value;

        if (settings.ReadinessCacheSeconds > 0)
        {
            var cached = cache.TryGet(nowUtc);
            if (cached is not null)
            {
                return ToResult(cached);
            }
        }

        var dbResult = await databaseProbe.CheckAsync(settings.ExpectedMigrationId, cancellationToken);
        var secretStoreHealthy = await secretStore.IsHealthyAsync(cancellationToken);
        var keyRingHealthy = !settings.RequireKeyRing
            || await keyRingProbe.CheckRuntimeHealthAsync(cancellationToken);
        var signingKeysHealthy = !settings.RequireSigningKeys || keyMaterialProbe.IsHealthy;
        var schemaMatched = dbResult.Connected && dbResult.ExpectedMigrationPresent;

        var snapshot = new ReadinessSnapshot
        {
            IsReady = dbResult.Connected && schemaMatched && secretStoreHealthy && keyRingHealthy && signingKeysHealthy,
            Component = settings.ComponentName,
            DatabaseHealthy = dbResult.Connected,
            SchemaMatched = schemaMatched,
            SecretStoreHealthy = secretStoreHealthy,
            KeyRingHealthy = keyRingHealthy,
            SigningKeysHealthy = signingKeysHealthy,
            CheckedAtUtc = nowUtc,
        };

        if (settings.ReadinessCacheSeconds > 0)
        {
            cache.Set(snapshot, TimeSpan.FromSeconds(settings.ReadinessCacheSeconds), nowUtc);
        }

        return ToResult(snapshot);
    }

    private static ErrorOr<ReadinessSnapshot> ToResult(ReadinessSnapshot snapshot)
    {
        if (snapshot.IsReady)
        {
            return snapshot;
        }

        if (!snapshot.DatabaseHealthy)
        {
            return Errors.Platform.DatabaseUnavailable;
        }

        if (!snapshot.SchemaMatched)
        {
            return Errors.Platform.SchemaVersionMismatch;
        }

        if (!snapshot.SecretStoreHealthy)
        {
            return Errors.Platform.SecretStoreUnavailable;
        }

        if (!snapshot.SigningKeysHealthy)
        {
            return Errors.Platform.SigningKeyUnavailable;
        }

        return Errors.Platform.KeyRingUnavailable;
    }
}
