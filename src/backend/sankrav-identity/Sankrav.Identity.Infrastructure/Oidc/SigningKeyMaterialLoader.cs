using ErrorOr;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed record LoadedKeySet(
    SigningCredentials ActiveSigningKey,
    IReadOnlyList<SigningCredentials> PublishedSigningKeys,
    EncryptingCredentials EncryptionKey,
    IReadOnlySet<string> DeniedKeyIds,
    bool RotationDue);

public sealed record KeyMaterialLoadOutcome(
    LoadedKeySet? Material,
    Error? Failure,
    IReadOnlySet<string> DeniedKeyIds,
    string? RegistryActiveKeyId,
    bool CanKeepVerifiedFallback,
    bool KeepReady)
{
    public IReadOnlyList<SigningCredentials>? VerifiedSupplementalKeys { get; init; }
    public bool NeedsFastRetry { get; init; }
}

internal sealed partial class SigningKeyMaterialLoader(
    Func<NpgsqlDataSource> databaseFactory,
    SecretStoreKeyMaterialProvider keyProvider,
    TimeProvider clock,
    ILogger? logger)
{
    private readonly ILogger _logger = logger ?? NullLogger.Instance;

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Skipping unreadable non-active signing key '{KeyId}' ({ErrorCode}) while keeping active key '{ActiveKeyId}'.")]
    private static partial void LogSkippedNonActiveKey(
        ILogger logger,
        string keyId,
        string errorCode,
        string activeKeyId);

    [LoggerMessage(
        Level = LogLevel.Critical,
        Message = "Promoted key '{ActiveKeyId}' is unreadable ({ErrorCode}); retaining non-denied '{PreviousKeyId}'.")]
    private static partial void LogRetainedPreviousActiveKey(
        ILogger logger,
        string activeKeyId,
        string errorCode,
        string previousKeyId);

    [LoggerMessage(
        Level = LogLevel.Critical,
        Message = "Signing key unavailable: active key '{KeyId}' failed ({ErrorCode}); token signing halted or degraded.")]
    private static partial void LogSigningKeyUnavailable(ILogger logger, string keyId, string errorCode);

    [LoggerMessage(
        Level = LogLevel.Critical,
        Message = "Signing key unavailable: credentials withdrawn ({Reason}); JWKS and token signing halted.")]
    private static partial void LogCredentialsWithdrawnMessage(ILogger logger, string reason);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Transient secret-store outage reading non-active key '{KeyId}'; retaining verified JWKS set.")]
    private static partial void LogTransientNonActiveOutage(ILogger logger, string keyId);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Transient secret-store outage reading non-active key '{KeyId}'; "
            + "serving partial JWKS set with active key '{ActiveKeyId}'.")]
    private static partial void LogTransientNonActiveOutagePartial(
        ILogger logger,
        string keyId,
        string activeKeyId);

    public void LogUnavailable(string keyId, string errorCode)
    {
        IdentityTelemetry.OidcKeyMissCounter.Add(1);
        LogSigningKeyUnavailable(_logger, keyId, errorCode);
    }

    public void LogWithdrawn(string reason)
    {
        IdentityTelemetry.OidcKeyMissCounter.Add(1);
        LogCredentialsWithdrawnMessage(_logger, reason);
    }

    public async Task<KeyMaterialLoadOutcome> LoadAsync(
        SigningRegistrySnapshot registry,
        Func<KeyReferenceRecord, bool> isRotationDue,
        string? currentActiveKeyId,
        EncryptingCredentials? existingEncryption,
        CancellationToken cancellationToken)
    {
        var records = registry.Records;
        var settings = registry.Settings;
        var (orderedIds, deniedIds, activeRecord) = registry.Selection;
        if (activeRecord is null || orderedIds.Count == 0)
        {
            if (orderedIds.Count > 0)
            {
                await VerifyReadableKeysAsync(orderedIds, records, cancellationToken);
            }

            LogUnavailable("none", Errors.KeyCustody.KeyRevoked.Code);
            return new KeyMaterialLoadOutcome(null, Errors.KeyCustody.KeyRevoked, deniedIds, null, false, false);
        }

        var configuredActive = settings.ActiveSigningKeyId?.Trim();
        if (!string.IsNullOrEmpty(configuredActive)
            && !records.Any(r => string.Equals(r.KeyId, configuredActive, StringComparison.Ordinal)))
        {
            var configuredCheck = await keyProvider.LoadSigningKeyAsync(configuredActive, cancellationToken);
            if (configuredCheck.IsError)
            {
                await VerifyReadableKeysAsync(orderedIds, records, cancellationToken);
                LogUnavailable(configuredActive, configuredCheck.FirstError.Code);
                var transient = configuredCheck.FirstError.Code == Errors.Platform.SecretStoreUnavailableCode;
                return new KeyMaterialLoadOutcome(
                    null, configuredCheck.FirstError, deniedIds, activeRecord.KeyId, transient, KeepReady: false);
            }
        }

        var signingOutcome = await LoadSigningCredentialsAsync(
            orderedIds, records, deniedIds, activeRecord.KeyId, currentActiveKeyId, cancellationToken);
        if (signingOutcome.Failure is not null)
        {
            return signingOutcome;
        }

        var encCreds = existingEncryption;
        var encryptionId = settings.ActiveEncryptionKeyId?.Trim() ?? string.Empty;
        if (encCreds is null || !string.Equals(encCreds.Key.KeyId, encryptionId, StringComparison.Ordinal))
        {
            var encryption = await keyProvider.LoadEncryptionKeyAsync(encryptionId, cancellationToken);
            if (encryption.IsError)
            {
                LogUnavailable(encryptionId, encryption.FirstError.Code);
                var transient = encryption.FirstError.Code == Errors.Platform.SecretStoreUnavailableCode;
                return new KeyMaterialLoadOutcome(
                    null, encryption.FirstError, deniedIds, activeRecord.KeyId, transient, KeepReady: false);
            }

            encCreds = new EncryptingCredentials(
                encryption.Value,
                SecurityAlgorithms.Aes256KW,
                SecurityAlgorithms.Aes256CbcHmacSha512);
        }
        var loadedKeys = signingOutcome.Material!.PublishedSigningKeys;

        var material = new LoadedKeySet(loadedKeys[0], loadedKeys, encCreds, deniedIds, isRotationDue(activeRecord));
        return new KeyMaterialLoadOutcome(material, null, deniedIds, activeRecord.KeyId, true, true)
        {
            NeedsFastRetry = signingOutcome.NeedsFastRetry,
        };
    }

    private async Task<KeyMaterialLoadOutcome> LoadSigningCredentialsAsync(
        List<string> orderedIds,
        IReadOnlyList<KeyReferenceRecord> records,
        HashSet<string> deniedIds,
        string activeKeyId,
        string? currentActiveKeyId,
        CancellationToken cancellationToken)
    {
        Error? activeError = null;
        Error? nonActiveTransientError = null;
        var hasEarlierSet = !string.IsNullOrEmpty(currentActiveKeyId);
        var signingKeys = new List<SigningCredentials>(orderedIds.Count);
        foreach (var id in orderedIds)
        {
            var isActive = string.Equals(id, activeKeyId, StringComparison.Ordinal);
            var loaded = await keyProvider.LoadSigningKeyAsync(id, cancellationToken);
            if (!loaded.IsError)
            {
                signingKeys.Add(new SigningCredentials(loaded.Value, SecurityAlgorithms.RsaSha256));
                continue;
            }

            var err = loaded.FirstError;
            if (err.Code == Errors.Platform.SecretStoreUnavailableCode)
            {
                if (isActive)
                {
                    LogUnavailable(activeKeyId, err.Code);
                    return new KeyMaterialLoadOutcome(
                        null, err, deniedIds, activeKeyId, CanKeepVerifiedFallback: true, KeepReady: false);
                }

                IdentityTelemetry.OidcKeyMissCounter.Add(1);
                if (hasEarlierSet)
                {
                    LogTransientNonActiveOutage(_logger, id);
                }
                else
                {
                    LogTransientNonActiveOutagePartial(_logger, id, activeKeyId);
                }

                nonActiveTransientError ??= err;
                continue;
            }

            if (isActive)
            {
                activeError = err;
                continue;
            }

            IdentityTelemetry.OidcKeyMissCounter.Add(1);
            LogSkippedNonActiveKey(_logger, id, err.Code, activeKeyId);
        }

        await StampVerifiedKeysIfNeededAsync(records, signingKeys, cancellationToken);

        if (activeError is not null)
        {
            return BuildActiveFailureOutcome(records, deniedIds, activeKeyId, currentActiveKeyId, activeError.Value, signingKeys);
        }

        if (nonActiveTransientError is not null)
        {
            return BuildNonActiveTransientOutcome(
                hasEarlierSet, nonActiveTransientError.Value, deniedIds, activeKeyId, signingKeys);
        }

        if (signingKeys.Count == 0)
        {
            LogUnavailable(activeKeyId, Errors.KeyCustody.KeyRevoked.Code);
            return new KeyMaterialLoadOutcome(null, Errors.KeyCustody.KeyRevoked, deniedIds, activeKeyId, false, false);
        }

        var partial = new LoadedKeySet(signingKeys[0], signingKeys, null!, deniedIds, false);
        return new KeyMaterialLoadOutcome(partial, null, deniedIds, activeKeyId, true, true);
    }

    private static KeyMaterialLoadOutcome BuildNonActiveTransientOutcome(
        bool hasEarlierSet,
        Error transientError,
        HashSet<string> deniedIds,
        string activeKeyId,
        List<SigningCredentials> signingKeys)
    {
        if (!hasEarlierSet && signingKeys.Count > 0)
        {
            var partial = new LoadedKeySet(signingKeys[0], signingKeys, null!, deniedIds, false);
            return new KeyMaterialLoadOutcome(partial, null, deniedIds, activeKeyId, true, true)
            {
                NeedsFastRetry = true,
            };
        }

        return new KeyMaterialLoadOutcome(
            null, transientError, deniedIds, activeKeyId, CanKeepVerifiedFallback: true, KeepReady: true)
        {
            VerifiedSupplementalKeys = signingKeys,
            NeedsFastRetry = true,
        };
    }

    private KeyMaterialLoadOutcome BuildActiveFailureOutcome(
        IReadOnlyList<KeyReferenceRecord> records,
        HashSet<string> deniedIds,
        string activeKeyId,
        string? currentActiveKeyId,
        Error activeError,
        List<SigningCredentials> signingKeys)
    {
        if (CanRetainPreviousKey(records, deniedIds, activeKeyId, currentActiveKeyId))
        {
            IdentityTelemetry.OidcKeyMissCounter.Add(1);
            LogRetainedPreviousActiveKey(_logger, activeKeyId, activeError.Code, currentActiveKeyId!);
            return new KeyMaterialLoadOutcome(
                null, Errors.Oidc.ActiveKeyUnreadableRetainPrevious, deniedIds, activeKeyId,
                CanKeepVerifiedFallback: true, KeepReady: true)
            {
                VerifiedSupplementalKeys = signingKeys,
            };
        }

        LogUnavailable(activeKeyId, activeError.Code);
        return new KeyMaterialLoadOutcome(null, activeError, deniedIds, activeKeyId, false, false);
    }

    private async Task VerifyReadableKeysAsync(
        List<string> orderedIds,
        IReadOnlyList<KeyReferenceRecord> records,
        CancellationToken cancellationToken)
    {
        var loadedKeys = new List<SigningCredentials>(orderedIds.Count);
        foreach (var id in orderedIds)
        {
            var loaded = await keyProvider.LoadSigningKeyAsync(id, cancellationToken);
            if (!loaded.IsError)
            {
                loadedKeys.Add(new SigningCredentials(loaded.Value, SecurityAlgorithms.RsaSha256));
            }
        }

        if (loadedKeys.Count > 0)
        {
            await StampVerifiedKeysIfNeededAsync(records, loadedKeys, cancellationToken);
        }
    }

    private async Task StampVerifiedKeysIfNeededAsync(
        IReadOnlyList<KeyReferenceRecord> records,
        IReadOnlyList<SigningCredentials> loadedKeys,
        CancellationToken cancellationToken)
    {
        var unverifiedIds = new List<string>();
        foreach (var cred in loadedKeys)
        {
            var kid = cred.Kid;
            if (string.IsNullOrEmpty(kid))
            {
                continue;
            }

            if (records.Any(r => string.Equals(r.KeyId, kid, StringComparison.Ordinal) && r.VerifiedAtUtc is null))
            {
                unverifiedIds.Add(kid);
            }
        }

        if (unverifiedIds.Count == 0)
        {
            return;
        }

        try
        {
            await using var cmd = databaseFactory().CreateCommand(SigningKeyRegistrySql.MarkVerified);
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            cmd.Parameters.AddWithValue("key_ids", NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Text, unverifiedIds.ToArray());
            await cmd.ExecuteNonQueryAsync(cancellationToken);
        }
        catch (NpgsqlException)
        {
            // Non-fatal metadata stamp; will retry on next load.
        }
    }

    private static bool CanRetainPreviousKey(
        IReadOnlyList<KeyReferenceRecord> records,
        HashSet<string> deniedIds,
        string activeKeyId,
        string? currentActiveKeyId) =>
        !string.IsNullOrEmpty(currentActiveKeyId)
        && !string.Equals(currentActiveKeyId, activeKeyId, StringComparison.Ordinal)
        && !deniedIds.Contains(currentActiveKeyId)
        && records.Any(r => string.Equals(r.KeyId, currentActiveKeyId, StringComparison.Ordinal)
            && r.State == SigningKeyState.Previous);
}
