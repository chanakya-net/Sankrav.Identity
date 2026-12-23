using ErrorOr;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed class SigningKeyManager(
    Func<NpgsqlDataSource> databaseFactory,
    SecretStoreKeyMaterialProvider keyProvider,
    IOptionsMonitor<SecretStoreOptions> secretOptions,
    IOptions<OidcServerOptions> oidcOptions,
    TimeProvider clock,
    ILogger<SigningKeyManager>? logger = null) : ISigningKeyManager
{
    public const string KeyRegistryChangedChannel = "identity_key_registry_changed";

    private readonly SigningKeyMaterialLoader _materialLoader = new(databaseFactory, keyProvider, clock, logger);

    public async Task<IReadOnlyList<KeyReferenceRecord>> ListKeysAsync(CancellationToken cancellationToken)
    {
        await using var cmd = databaseFactory().CreateCommand(SigningKeyRegistrySql.ListAll);
        var list = new List<KeyReferenceRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(SigningKeyRegistrySql.ReadRecord(reader));
        }

        return list;
    }

    public bool IsRotationDue(KeyReferenceRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (record.State != SigningKeyState.Current)
        {
            return false;
        }

        var baseline = record.ActivatedAtUtc ?? record.CreatedAtUtc;
        var intervalDays = Math.Max(1, oidcOptions.Value.KeyRotationIntervalDays);
        return (clock.GetUtcNow() - baseline) >= TimeSpan.FromDays(intervalDays);
    }

    public async Task<ErrorOr<KeyReferenceRecord>> RegisterNextKeyAsync(
        string keyId,
        CancellationToken cancellationToken,
        string? actor = null)
    {
        var now = clock.GetUtcNow();
        var recordResult = KeyReferenceRecord.Create(keyId, "RS256", SigningKeyState.Next, now);
        if (recordResult.IsError)
        {
            return recordResult.Errors;
        }

        var normalizedId = recordResult.Value.KeyId;
        var loaded = await keyProvider.LoadSigningKeyAsync(normalizedId, cancellationToken);
        if (loaded.IsError)
        {
            return loaded.Errors;
        }

        await EnsureBootstrapKeyIfEmptyAsync(cancellationToken);

        await using var cmd = databaseFactory().CreateCommand(SigningKeyRegistrySql.InsertNext);
        cmd.Parameters.AddWithValue("key_id", normalizedId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("outcome", SigningKeyRegistrySql.FormatAuditOutcome("register_next", normalizedId, actor));
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? SigningKeyRegistrySql.ReadRecord(reader)
            : Errors.Oidc.KeyStateTransitionInvalid;
    }

    public async Task<ErrorOr<KeyReferenceRecord>> PromoteNextKeyAsync(
        string keyId,
        CancellationToken cancellationToken,
        bool force = false,
        string? actor = null)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedId = keyId.Trim();
        var loaded = await keyProvider.LoadSigningKeyAsync(normalizedId, cancellationToken);
        if (loaded.IsError)
        {
            return loaded.Errors;
        }

        await EnsureBootstrapKeyIfEmptyAsync(cancellationToken);
        return await ExecutePromotionTxAsync(normalizedId, force, actor, cancellationToken);
    }

    public async Task<ErrorOr<KeyReferenceRecord>> RemoveRetiringKeyAsync(
        string keyId,
        CancellationToken cancellationToken,
        bool force = false,
        string? actor = null)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedId = keyId.Trim();
        var now = clock.GetUtcNow();
        var minChanged = now.AddHours(-Math.Max(0, oidcOptions.Value.KeyOverlapHours));
        var action = force ? "retire_force" : "retire";
        await using var cmd = databaseFactory().CreateCommand(SigningKeyRegistrySql.RetirePrevious);
        cmd.Parameters.AddWithValue("key_id", normalizedId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("force", force);
        cmd.Parameters.AddWithValue("min_changed", minChanged);
        cmd.Parameters.AddWithValue("outcome", SigningKeyRegistrySql.FormatAuditOutcome(action, normalizedId, actor));
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        if (await reader.ReadAsync(cancellationToken))
        {
            return SigningKeyRegistrySql.ReadRecord(reader);
        }

        return await HasKeyInStateAsync(normalizedId, "Previous", cancellationToken)
            ? Errors.Oidc.KeyOverlapNotElapsed
            : Errors.Oidc.KeyStateTransitionInvalid;
    }

    public async Task<ErrorOr<KeyReferenceRecord>> DenyKeyAsync(
        string keyId,
        string? replacementKeyId,
        CancellationToken cancellationToken,
        string? actor = null)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedId = keyId.Trim();
        var replacement = string.IsNullOrWhiteSpace(replacementKeyId) ? null : replacementKeyId.Trim();
        if (replacement is not null)
        {
            if (string.Equals(replacement, normalizedId, StringComparison.Ordinal))
            {
                return Errors.Oidc.KeyStateTransitionInvalid;
            }

            var checkReplacement = await keyProvider.LoadSigningKeyAsync(replacement, cancellationToken);
            if (checkReplacement.IsError)
            {
                return checkReplacement.Errors;
            }
        }

        await EnsureBootstrapKeyIfEmptyAsync(cancellationToken);
        return await ExecuteDenyTxAsync(normalizedId, replacement, actor, cancellationToken);
    }

    public void LogCredentialsWithdrawn(string reason) => _materialLoader.LogWithdrawn(reason);

    public async Task<KeyMaterialLoadOutcome> LoadPublishedMaterialAsync(
        CancellationToken cancellationToken,
        string? currentActiveKeyId = null) =>
        await LoadPublishedMaterialAsync(await ReadRegistryAsync(cancellationToken), currentActiveKeyId, null, cancellationToken);

    public async Task<SigningRegistrySnapshot?> ReadRegistryAsync(CancellationToken cancellationToken)
    {
        var settings = secretOptions.CurrentValue;
        IReadOnlyList<KeyReferenceRecord> records;
        try
        {
            records = await ListKeysAsync(cancellationToken);
            if (records.Count == 0 && !string.IsNullOrWhiteSpace(settings.ActiveSigningKeyId))
            {
                await EnsureBootstrapKeyIfEmptyAsync(cancellationToken);
                records = await ListKeysAsync(cancellationToken);
            }
        }
        catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException)
        {
            _materialLoader.LogUnavailable("registry", Errors.Oidc.KeyRegistryUnavailable.Code);
            return null;
        }

        return new SigningRegistrySnapshot(records, settings);
    }

    public Task<KeyMaterialLoadOutcome> LoadPublishedMaterialAsync(
        SigningRegistrySnapshot? registry,
        string? currentActiveKeyId,
        EncryptingCredentials? existingEncryption,
        CancellationToken cancellationToken)
    {
        if (registry is null)
        {
            return Task.FromResult(new KeyMaterialLoadOutcome(
                null, Errors.Oidc.KeyRegistryUnavailable, new HashSet<string>(StringComparer.Ordinal), null,
                CanKeepVerifiedFallback: true, KeepReady: false));
        }

        return _materialLoader.LoadAsync(
            registry,
            IsRotationDue,
            currentActiveKeyId,
            existingEncryption,
            cancellationToken);
    }

    private async Task<ErrorOr<KeyReferenceRecord>> ExecutePromotionTxAsync(
        string normalizedId,
        bool force,
        string? actor,
        CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var minCreated = now.AddHours(-Math.Max(0, oidcOptions.Value.KeyOverlapHours));
        await using var conn = await databaseFactory().OpenConnectionAsync(cancellationToken);
        await using var tx = await conn.BeginTransactionAsync(cancellationToken);

        DateTimeOffset? createdAt;
        await using (var lockCmd = new NpgsqlCommand(SigningKeyRegistrySql.LockNextForPromote, conn, tx))
        {
            lockCmd.Parameters.AddWithValue("key_id", normalizedId);
            var raw = await lockCmd.ExecuteScalarAsync(cancellationToken);
            createdAt = raw is DateTimeOffset dt ? dt : raw is DateTime utc ? new DateTimeOffset(utc, TimeSpan.Zero) : null;
        }

        if (createdAt is null)
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.Oidc.KeyStateTransitionInvalid;
        }

        if (!force && createdAt.Value > minCreated && await HasCurrentKeyInTxAsync(conn, tx, cancellationToken))
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.Oidc.KeyOverlapNotElapsed;
        }

        await using (var demoteCmd = new NpgsqlCommand(SigningKeyRegistrySql.DemoteCurrent, conn, tx))
        {
            demoteCmd.Parameters.AddWithValue("now", now);
            await demoteCmd.ExecuteNonQueryAsync(cancellationToken);
        }

        KeyReferenceRecord? promotedRecord = null;
        var action = force ? "promote_force" : "promote";
        await using (var promoteCmd = new NpgsqlCommand(SigningKeyRegistrySql.PromoteLockedNext, conn, tx))
        {
            promoteCmd.Parameters.AddWithValue("key_id", normalizedId);
            promoteCmd.Parameters.AddWithValue("now", now);
            promoteCmd.Parameters.AddWithValue("outcome", SigningKeyRegistrySql.FormatAuditOutcome(action, normalizedId, actor));
            await using var reader = await promoteCmd.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                promotedRecord = SigningKeyRegistrySql.ReadRecord(reader);
            }
        }

        if (promotedRecord is null)
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.Oidc.KeyStateTransitionInvalid;
        }

        await tx.CommitAsync(cancellationToken);
        return promotedRecord;
    }

    private async Task<ErrorOr<KeyReferenceRecord>> ExecuteDenyTxAsync(
        string normalizedId,
        string? replacement,
        string? actor,
        CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        await using var conn = await databaseFactory().OpenConnectionAsync(cancellationToken);
        await using var tx = await conn.BeginTransactionAsync(cancellationToken);

        if (replacement is not null && !await LockKeyInStateAsync(conn, tx, replacement, "Next", cancellationToken))
        {
            await tx.RollbackAsync(cancellationToken);
            return await KeyExistsAsync(normalizedId, cancellationToken)
                ? Errors.Oidc.KeyStateTransitionInvalid
                : Errors.KeyCustody.KeyNotFound;
        }

        KeyReferenceRecord? deniedRecord = null;
        await using (var denyCmd = new NpgsqlCommand(SigningKeyRegistrySql.DenyKey, conn, tx))
        {
            denyCmd.Parameters.AddWithValue("key_id", normalizedId);
            denyCmd.Parameters.AddWithValue("now", now);
            denyCmd.Parameters.AddWithValue("outcome", SigningKeyRegistrySql.FormatAuditOutcome("deny", normalizedId, actor));
            await using var reader = await denyCmd.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                deniedRecord = SigningKeyRegistrySql.ReadRecord(reader);
            }
        }

        if (deniedRecord is null)
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.KeyCustody.KeyNotFound;
        }

        if (replacement is not null)
        {
            await PromoteReplacementInTxAsync(conn, tx, replacement, now, actor, cancellationToken);
        }

        await tx.CommitAsync(cancellationToken);
        return deniedRecord;
    }

    private static async Task<bool> HasCurrentKeyInTxAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        CancellationToken cancellationToken)
    {
        const string sql = "SELECT EXISTS(SELECT 1 FROM public.identity_key_references WHERE state = 'Current')";
        await using var cmd = new NpgsqlCommand(sql, conn, tx);
        return await cmd.ExecuteScalarAsync(cancellationToken) is true;
    }

    private static async Task<bool> LockKeyInStateAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string keyId,
        string state,
        CancellationToken cancellationToken)
    {
        const string sql = "SELECT 1 FROM public.identity_key_references WHERE key_id = @id AND state = @state FOR UPDATE";
        await using var cmd = new NpgsqlCommand(sql, conn, tx);
        cmd.Parameters.AddWithValue("id", keyId);
        cmd.Parameters.AddWithValue("state", state);
        return await cmd.ExecuteScalarAsync(cancellationToken) is not null;
    }

    private static async Task PromoteReplacementInTxAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string replacement,
        DateTimeOffset now,
        string? actor,
        CancellationToken cancellationToken)
    {
        await using (var demoteCmd = new NpgsqlCommand(SigningKeyRegistrySql.DemoteCurrent, conn, tx))
        {
            demoteCmd.Parameters.AddWithValue("now", now);
            await demoteCmd.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var promoteCmd = new NpgsqlCommand(SigningKeyRegistrySql.PromoteReplacement, conn, tx);
        promoteCmd.Parameters.AddWithValue("replacement", replacement);
        promoteCmd.Parameters.AddWithValue("now", now);
        promoteCmd.Parameters.AddWithValue(
            "outcome",
            SigningKeyRegistrySql.FormatAuditOutcome("promote_replacement", replacement, actor));
        await promoteCmd.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task EnsureBootstrapKeyIfEmptyAsync(CancellationToken cancellationToken)
    {
        var configured = secretOptions.CurrentValue.ActiveSigningKeyId?.Trim();
        if (string.IsNullOrWhiteSpace(configured))
        {
            return;
        }

        await using var cmd = databaseFactory().CreateCommand(SigningKeyRegistrySql.BootstrapIfEmpty);
        cmd.Parameters.AddWithValue("key_id", configured);
        cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<bool> HasKeyInStateAsync(string keyId, string state, CancellationToken cancellationToken)
    {
        const string sql = "SELECT EXISTS(SELECT 1 FROM public.identity_key_references WHERE key_id = @id AND state = @state)";
        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue("id", keyId);
        cmd.Parameters.AddWithValue("state", state);
        return await cmd.ExecuteScalarAsync(cancellationToken) is true;
    }

    private async Task<bool> KeyExistsAsync(string keyId, CancellationToken cancellationToken)
    {
        const string sql = "SELECT EXISTS(SELECT 1 FROM public.identity_key_references WHERE key_id = @id)";
        await using var cmd = databaseFactory().CreateCommand(sql);
        cmd.Parameters.AddWithValue("id", keyId);
        return await cmd.ExecuteScalarAsync(cancellationToken) is true;
    }
}
