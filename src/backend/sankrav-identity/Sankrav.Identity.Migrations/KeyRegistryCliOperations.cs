using Microsoft.EntityFrameworkCore;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations;

public static class KeyRegistryCliOperations
{
    public static async Task EnsureBootstrapKeyIfEmptyAsync(
        IdentityDbContext dbContext,
        string? configuredKeyId)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        if (string.IsNullOrWhiteSpace(configuredKeyId))
        {
            return;
        }

        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand(
            """
            INSERT INTO public.identity_key_references
              (key_id, algorithm, state, created_at_utc, state_changed_at_utc, activated_at_utc)
            SELECT @key_id, 'RS256', 'Current', @now, @now, @now
            WHERE NOT EXISTS (SELECT 1 FROM public.identity_key_references)
            ON CONFLICT (key_id) DO NOTHING;
            """,
            conn);
        cmd.Parameters.AddWithValue("key_id", configuredKeyId.Trim());
        cmd.Parameters.AddWithValue("now", DateTimeOffset.UtcNow);
        await cmd.ExecuteNonQueryAsync();
    }

    public static async Task<int> ListKeysAsync(IdentityDbContext dbContext, int rotationIntervalDays = 90)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand(
            """
            SELECT key_id, algorithm, state, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc, verified_at_utc
            FROM public.identity_key_references
            ORDER BY created_at_utc, key_id
            """,
            conn);
        var now = DateTimeOffset.UtcNow;
        var interval = TimeSpan.FromDays(Math.Max(1, rotationIntervalDays));
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            var keyId = reader.GetString(0);
            var alg = reader.GetString(1);
            var state = reader.GetString(2);
            var created = reader.GetFieldValue<DateTimeOffset>(3);
            var activated = reader.IsDBNull(4) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(4);
            var verified = !reader.IsDBNull(7);
            var due = string.Equals(state, "Current", StringComparison.OrdinalIgnoreCase)
                && (now - (activated ?? created)) >= interval;
            Console.WriteLine($"{keyId}\t{alg}\t{state}\tverified={verified}\trotation_due={due}\tcreated={created:O}");
        }

        return 0;
    }

    public static async Task<int> RegisterNextKeyAsync(IdentityDbContext dbContext, string keyId)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        var created = KeyReferenceRecord.Create(keyId, "RS256", SigningKeyState.Next, DateTimeOffset.UtcNow);
        if (created.IsError)
        {
            Console.Error.WriteLine($"Invalid key ID: {created.FirstError.Description}");
            return 2;
        }

        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand(
            """
            WITH inserted AS (
              INSERT INTO public.identity_key_references
                (key_id, algorithm, state, created_at_utc, state_changed_at_utc)
              VALUES (@key_id, 'RS256', 'Next', @now, @now)
              ON CONFLICT (key_id) DO NOTHING
              RETURNING key_id
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM inserted
            )
            SELECT EXISTS(
              SELECT 1 FROM inserted CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id)
            );
            """,
            conn);
        cmd.Parameters.AddWithValue("key_id", created.Value.KeyId);
        cmd.Parameters.AddWithValue("now", DateTimeOffset.UtcNow);
        cmd.Parameters.AddWithValue("outcome", FormatAudit("register_next", created.Value.KeyId, actor));
        if (await cmd.ExecuteScalarAsync() is not true)
        {
            Console.Error.WriteLine($"Signing key '{created.Value.KeyId}' already exists.");
            return 1;
        }

        Console.WriteLine($"Registered next signing key '{created.Value.KeyId}'.");
        return 0;
    }

    public static async Task<int> PromoteKeyAsync(
        IdentityDbContext dbContext,
        string keyId,
        bool force = false,
        int overlapHours = 24)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        if (string.IsNullOrWhiteSpace(keyId))
        {
            Console.Error.WriteLine("Key ID is required.");
            return 2;
        }

        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        var normalized = keyId.Trim();
        var now = DateTimeOffset.UtcNow;
        var minCreated = now.AddHours(-Math.Max(0, overlapHours));
        var action = force ? "promote_force" : "promote";
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var tx = await conn.BeginTransactionAsync();

        if (!await LockPromotableNextKeyAsync(conn, tx, normalized, force, minCreated))
        {
            await tx.RollbackAsync();
            Console.Error.WriteLine(
                $"Cannot promote '{normalized}': key must be Next, loaded by a Host replica, and past overlap (or pass --force).");
            return 1;
        }

        await DemoteCurrentAsync(conn, tx, now);

        await using (var promoteCmd = new NpgsqlCommand(
            """
            WITH promoted AS (
              UPDATE public.identity_key_references
              SET state = 'Current', state_changed_at_utc = @now, activated_at_utc = COALESCE(activated_at_utc, @now)
              WHERE key_id = @key_id AND state = 'Next'
              RETURNING key_id
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM promoted
            )
            SELECT EXISTS(
              SELECT 1 FROM promoted CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id)
            );
            """,
            conn, tx))
        {
            promoteCmd.Parameters.AddWithValue("key_id", normalized);
            promoteCmd.Parameters.AddWithValue("now", now);
            promoteCmd.Parameters.AddWithValue("outcome", FormatAudit(action, normalized, actor));
            await promoteCmd.ExecuteScalarAsync();
        }

        await tx.CommitAsync();
        Console.WriteLine($"Promoted signing key '{normalized}' to Current.");
        return 0;
    }

    public static async Task<int> RetireKeyAsync(
        IdentityDbContext dbContext,
        string keyId,
        bool force = false,
        int overlapHours = 24)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        if (string.IsNullOrWhiteSpace(keyId))
        {
            Console.Error.WriteLine("Key ID is required.");
            return 2;
        }

        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        var normalized = keyId.Trim();
        var now = DateTimeOffset.UtcNow;
        var minChanged = now.AddHours(-Math.Max(0, overlapHours));
        var action = force ? "retire_force" : "retire";
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand(
            """
            WITH updated AS (
              UPDATE public.identity_key_references
              SET state = 'Retired', state_changed_at_utc = @now, retired_at_utc = COALESCE(retired_at_utc, @now)
              WHERE key_id = @key_id AND state = 'Previous' AND (@force OR state_changed_at_utc <= @min_changed)
              RETURNING key_id
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM updated
            )
            SELECT EXISTS(
              SELECT 1 FROM updated CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id)
            );
            """,
            conn);
        cmd.Parameters.AddWithValue("key_id", normalized);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("force", force);
        cmd.Parameters.AddWithValue("min_changed", minChanged);
        cmd.Parameters.AddWithValue("outcome", FormatAudit(action, normalized, actor));
        if (await cmd.ExecuteScalarAsync() is not true)
        {
            Console.Error.WriteLine(
                $"Cannot retire '{normalized}': key must be in Previous state and satisfy overlap window (use --force to override).");
            return 1;
        }

        Console.WriteLine($"Retired signing key '{normalized}'.");
        return 0;
    }

    public static async Task<int> DenyKeyAsync(
        IdentityDbContext dbContext,
        string keyId,
        string? replacementKeyId,
        bool force = false)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        if (string.IsNullOrWhiteSpace(keyId))
        {
            Console.Error.WriteLine("Key ID is required.");
            return 2;
        }

        var normalized = keyId.Trim();
        var replacement = string.IsNullOrWhiteSpace(replacementKeyId) ? null : replacementKeyId.Trim();
        if (string.Equals(normalized, replacement, StringComparison.Ordinal))
        {
            Console.Error.WriteLine("Replacement key ID cannot match the denied key ID.");
            return 2;
        }

        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        var now = DateTimeOffset.UtcNow;
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var tx = await conn.BeginTransactionAsync();

        if (replacement is not null && !await LockVerifiedReplacementAsync(conn, tx, replacement, force))
        {
            await tx.RollbackAsync();
            Console.Error.WriteLine(
                $"Replacement key '{replacement}' must be in Next state and verified by a Host replica (or pass --force).");
            return 1;
        }

        await using (var denyCmd = new NpgsqlCommand(
            """
            WITH denied AS (
              UPDATE public.identity_key_references
              SET state = 'Denied', state_changed_at_utc = @now, denied_at_utc = COALESCE(denied_at_utc, @now)
              WHERE key_id = @key_id
              RETURNING key_id
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM denied
            )
            SELECT EXISTS(
              SELECT 1 FROM denied CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id)
            );
            """,
            conn, tx))
        {
            denyCmd.Parameters.AddWithValue("key_id", normalized);
            denyCmd.Parameters.AddWithValue("now", now);
            denyCmd.Parameters.AddWithValue("outcome", FormatAudit("deny", normalized, actor));
            if (await denyCmd.ExecuteScalarAsync() is not true)
            {
                await tx.RollbackAsync();
                Console.Error.WriteLine($"Signing key '{normalized}' was not found.");
                return 1;
            }
        }

        if (replacement is not null)
        {
            await PromoteReplacementAsync(conn, tx, replacement, now, actor, force);
        }

        await tx.CommitAsync();
        Console.WriteLine(replacement is null
            ? $"Denied signing key '{normalized}'."
            : $"Denied signing key '{normalized}' and promoted replacement '{replacement}'.");
        return 0;
    }

    private static async Task<bool> LockPromotableNextKeyAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string keyId,
        bool force,
        DateTimeOffset minCreated)
    {
        await using var cmd = new NpgsqlCommand(
            """
            SELECT 1 FROM public.identity_key_references
            WHERE key_id = @key_id
              AND state = 'Next'
              AND (
                @force
                OR (
                  verified_at_utc IS NOT NULL
                  AND (
                    created_at_utc <= @min_created
                    OR NOT EXISTS (SELECT 1 FROM public.identity_key_references WHERE state = 'Current')
                  )
                )
              )
            FOR UPDATE
            """,
            conn, tx);
        cmd.Parameters.AddWithValue("key_id", keyId);
        cmd.Parameters.AddWithValue("force", force);
        cmd.Parameters.AddWithValue("min_created", minCreated);
        return await cmd.ExecuteScalarAsync() is not null;
    }

    private static async Task<bool> LockVerifiedReplacementAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string replacement,
        bool force)
    {
        await using var checkRep = new NpgsqlCommand(
            """
            SELECT 1 FROM public.identity_key_references
            WHERE key_id = @replacement AND state = 'Next' AND (@force OR verified_at_utc IS NOT NULL)
            FOR UPDATE
            """,
            conn, tx);
        checkRep.Parameters.AddWithValue("replacement", replacement);
        checkRep.Parameters.AddWithValue("force", force);
        return await checkRep.ExecuteScalarAsync() is not null;
    }

    private static async Task PromoteReplacementAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string replacement,
        DateTimeOffset now,
        string actor,
        bool force)
    {
        await DemoteCurrentAsync(conn, tx, now);

        var action = force ? "promote_replacement_force" : "promote_replacement";
        await using var promoteCmd = new NpgsqlCommand(
            """
            WITH promoted AS (
              UPDATE public.identity_key_references
              SET state = 'Current', state_changed_at_utc = @now, activated_at_utc = COALESCE(activated_at_utc, @now)
              WHERE key_id = @replacement AND state = 'Next'
              RETURNING key_id
            )
            INSERT INTO public.account_audit (actor, method, outcome, recorded)
            SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM promoted;
            """,
            conn, tx);
        promoteCmd.Parameters.AddWithValue("replacement", replacement);
        promoteCmd.Parameters.AddWithValue("now", now);
        promoteCmd.Parameters.AddWithValue("outcome", FormatAudit(action, replacement, actor));
        await promoteCmd.ExecuteNonQueryAsync();
    }

    private static async Task DemoteCurrentAsync(NpgsqlConnection conn, NpgsqlTransaction tx, DateTimeOffset now)
    {
        await using var cmd = new NpgsqlCommand(
            """
            UPDATE public.identity_key_references
            SET state = 'Previous', state_changed_at_utc = @now, retired_at_utc = COALESCE(retired_at_utc, @now)
            WHERE state = 'Current';
            """,
            conn, tx);
        cmd.Parameters.AddWithValue("now", now);
        await cmd.ExecuteNonQueryAsync();
    }

    private static string FormatAudit(string action, string keyId, string actor)
    {
        var raw = $"{action}:{keyId}:{actor}";
        return raw.Length <= 120 ? raw : raw[..120];
    }
}
