using System.Text.Json;
using System.Text.RegularExpressions;
using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Events;

public sealed partial class EventSigningKeyStore(
    NpgsqlDataSource database,
    IOptions<OidcServerOptions> oidcOptions,
    TimeProvider clock) : IEventSigningKeyManager
{
    [GeneratedRegex("^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex KidPattern();

    private const string ListAllSql = """
        SELECT key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
        FROM public.identity_event_key_references
        ORDER BY CASE state WHEN 'Current' THEN 0 WHEN 'Next' THEN 1 WHEN 'Previous' THEN 2 WHEN 'Retired' THEN 3 ELSE 4 END,
                 created_at_utc DESC
        """;

    private const string ListPublishedSql = """
        SELECT public_jwk
        FROM public.identity_event_key_references
        WHERE state IN ('Current', 'Next', 'Previous')
        ORDER BY CASE state WHEN 'Current' THEN 0 WHEN 'Next' THEN 1 ELSE 2 END, created_at_utc DESC
        """;

    internal const string InsertNextSql = """
        WITH inserted AS (
          INSERT INTO public.identity_event_key_references
            (key_id, algorithm, state, public_jwk, created_at_utc, state_changed_at_utc)
          SELECT @key_id, 'RS256', 'Next', @public_jwk, @now, @now
          WHERE NOT EXISTS (SELECT 1 FROM public.identity_event_key_references WHERE key_id = @key_id)
            AND NOT EXISTS (SELECT 1 FROM public.identity_event_key_references WHERE state = 'Next')
          RETURNING key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'event_key', @outcome, @now FROM inserted
        )
        SELECT key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
        FROM inserted
        CROSS JOIN LATERAL pg_notify('identity_event_key_registry_changed', key_id)
        """;

    internal const string RetirePreviousSql = """
        WITH retired AS (
          UPDATE public.identity_event_key_references
          SET state = 'Retired', state_changed_at_utc = @now, retired_at_utc = @now
          WHERE key_id = @key_id AND state = 'Previous'
            AND (@force OR state_changed_at_utc IS NULL OR state_changed_at_utc <= @min_changed)
          RETURNING key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'event_key', @outcome, @now FROM retired
        )
        SELECT key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
        FROM retired
        CROSS JOIN LATERAL pg_notify('identity_event_key_registry_changed', key_id)
        """;

    public async Task<IReadOnlyList<EventKeyRecord>> ListKeysAsync(CancellationToken cancellationToken)
    {
        await using var cmd = database.CreateCommand(ListAllSql);
        var list = new List<EventKeyRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(ReadRecord(reader));
        }

        return list;
    }

    public async Task<IReadOnlyList<string>> GetPublishedPublicJwksAsync(CancellationToken cancellationToken)
    {
        await using var cmd = database.CreateCommand(ListPublishedSql);
        var list = new List<string>(3);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(reader.GetString(0));
        }

        return list;
    }

    public async Task<ErrorOr<EventKeyRecord>> RegisterNextKeyAsync(
        string keyId,
        string publicJwkJson,
        string actor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (string.IsNullOrWhiteSpace(keyId) || !KidPattern().IsMatch(keyId.Trim())
            || !IsValidPublicJwk(publicJwkJson, keyId.Trim()))
        {
            return Errors.KeyCustody.KeyMaterialInvalid;
        }

        var normalizedId = keyId.Trim();
        await using var cmd = database.CreateCommand(InsertNextSql);
        cmd.Parameters.AddWithValue("key_id", normalizedId);
        cmd.Parameters.AddWithValue("public_jwk", publicJwkJson.Trim());
        cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
        cmd.Parameters.AddWithValue("outcome", FormatOutcome("register_next", normalizedId, actor));
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? ReadRecord(reader)
            : Errors.Oidc.KeyStateTransitionInvalid;
    }

    public async Task<ErrorOr<EventKeyRecord>> PromoteNextKeyAsync(
        string keyId,
        string actor,
        bool force,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedId = keyId.Trim();
        var now = clock.GetUtcNow();
        var minCreated = now.AddHours(-Math.Max(0, oidcOptions.Value.KeyOverlapHours));

        await using var conn = await database.OpenConnectionAsync(cancellationToken);
        await using var tx = await conn.BeginTransactionAsync(cancellationToken);

        DateTimeOffset? createdAt;
        await using (var lockCmd = new NpgsqlCommand(
            "SELECT created_at_utc FROM public.identity_event_key_references WHERE key_id = @id AND state = 'Next' FOR UPDATE",
            conn,
            tx))
        {
            lockCmd.Parameters.AddWithValue("id", normalizedId);
            var raw = await lockCmd.ExecuteScalarAsync(cancellationToken);
            createdAt = raw is DateTimeOffset dt ? dt : raw is DateTime utc ? new DateTimeOffset(utc, TimeSpan.Zero) : null;
        }

        if (createdAt is null)
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.Oidc.KeyStateTransitionInvalid;
        }

        if (!force && createdAt.Value > minCreated && await HasCurrentInTxAsync(conn, tx, cancellationToken))
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.Oidc.KeyOverlapNotElapsed;
        }

        await DemoteCurrentInTxAsync(conn, tx, now, cancellationToken);
        var outcome = FormatOutcome(force ? "promote_force" : "promote", normalizedId, actor);
        var promoted = await PromoteLockedNextInTxAsync(conn, tx, normalizedId, now, outcome, cancellationToken);
        if (promoted is null)
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.Oidc.KeyStateTransitionInvalid;
        }

        await tx.CommitAsync(cancellationToken);
        return promoted;
    }

    public async Task<ErrorOr<EventKeyRecord>> RetirePreviousKeyAsync(
        string keyId,
        string actor,
        bool force,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedId = keyId.Trim();
        var now = clock.GetUtcNow();
        var minChanged = now.AddHours(-Math.Max(0, oidcOptions.Value.KeyOverlapHours));

        await using var cmd = database.CreateCommand(RetirePreviousSql);
        cmd.Parameters.AddWithValue("key_id", normalizedId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("force", force);
        cmd.Parameters.AddWithValue("min_changed", minChanged);
        cmd.Parameters.AddWithValue("outcome", FormatOutcome(force ? "retire_force" : "retire", normalizedId, actor));
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        if (await reader.ReadAsync(cancellationToken))
        {
            return ReadRecord(reader);
        }

        return Errors.Oidc.KeyStateTransitionInvalid;
    }

    public async Task<ErrorOr<EventKeyRecord>> DenyKeyAsync(
        string keyId,
        string? replacementKeyId,
        string actor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        var normalizedId = keyId.Trim();
        var replacement = string.IsNullOrWhiteSpace(replacementKeyId) ? null : replacementKeyId.Trim();
        if (replacement is not null && string.Equals(replacement, normalizedId, StringComparison.Ordinal))
        {
            return Errors.Oidc.KeyStateTransitionInvalid;
        }

        var now = clock.GetUtcNow();
        await using var conn = await database.OpenConnectionAsync(cancellationToken);
        await using var tx = await conn.BeginTransactionAsync(cancellationToken);

        if (replacement is not null && !await LockKeyInStateAsync(conn, tx, replacement, "Next", cancellationToken))
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.Oidc.KeyStateTransitionInvalid;
        }

        var denied = await DenyKeyInTxAsync(conn, tx, normalizedId, now, actor, cancellationToken);
        if (denied is null)
        {
            await tx.RollbackAsync(cancellationToken);
            return Errors.KeyCustody.KeyNotFound;
        }

        if (replacement is not null)
        {
            await DemoteCurrentInTxAsync(conn, tx, now, cancellationToken);
            var promoteOutcome = FormatOutcome("promote_force", replacement, actor);
            _ = await PromoteLockedNextInTxAsync(conn, tx, replacement, now, promoteOutcome, cancellationToken);
        }

        await tx.CommitAsync(cancellationToken);
        return denied;
    }

    private static async Task<bool> HasCurrentInTxAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        CancellationToken cancellationToken)
    {
        const string sql = "SELECT EXISTS(SELECT 1 FROM public.identity_event_key_references WHERE state = 'Current')";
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
        const string sql = "SELECT 1 FROM public.identity_event_key_references WHERE key_id = @id AND state = @state FOR UPDATE";
        await using var cmd = new NpgsqlCommand(sql, conn, tx);
        cmd.Parameters.AddWithValue("id", keyId);
        cmd.Parameters.AddWithValue("state", state);
        return await cmd.ExecuteScalarAsync(cancellationToken) is not null;
    }

    internal static async Task DemoteCurrentInTxAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        const string sql = """
            UPDATE public.identity_event_key_references
            SET state = 'Previous', state_changed_at_utc = @now
            WHERE state = 'Current'
            """;
        await using var cmd = new NpgsqlCommand(sql, conn, tx);
        cmd.Parameters.AddWithValue("now", now);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    internal static async Task<EventKeyRecord?> PromoteLockedNextInTxAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string keyId,
        DateTimeOffset now,
        string outcome,
        CancellationToken cancellationToken)
    {
        const string sql = """
            WITH promoted AS (
              UPDATE public.identity_event_key_references
              SET state = 'Current', state_changed_at_utc = @now, activated_at_utc = @now
              WHERE key_id = @id AND state = 'Next'
              RETURNING key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'event_key', @outcome, @now FROM promoted
            )
            SELECT key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
            FROM promoted
            CROSS JOIN LATERAL pg_notify('identity_event_key_registry_changed', key_id)
            """;
        await using var cmd = new NpgsqlCommand(sql, conn, tx);
        cmd.Parameters.AddWithValue("id", keyId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("outcome", outcome);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadRecord(reader) : null;
    }

    internal static async Task<EventKeyRecord?> DenyKeyInTxAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        string keyId,
        DateTimeOffset now,
        string actor,
        CancellationToken cancellationToken)
    {
        const string sql = """
            WITH denied AS (
              UPDATE public.identity_event_key_references
              SET state = 'Denied', state_changed_at_utc = @now, denied_at_utc = COALESCE(denied_at_utc, @now)
              WHERE key_id = @id
              RETURNING key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'event_key', @outcome, @now FROM denied
            )
            SELECT key_id, algorithm, state, public_jwk, created_at_utc, activated_at_utc, retired_at_utc, denied_at_utc
            FROM denied
            CROSS JOIN LATERAL pg_notify('identity_event_key_registry_changed', key_id)
            """;
        await using var cmd = new NpgsqlCommand(sql, conn, tx);
        cmd.Parameters.AddWithValue("id", keyId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("outcome", FormatOutcome("deny", keyId, actor));
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadRecord(reader) : null;
    }

    internal static bool IsValidPublicJwk(string json, string expectedKid)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            // Never allow private key parameters in the public registry.
            if (root.TryGetProperty("d", out _) || root.TryGetProperty("p", out _) || root.TryGetProperty("q", out _))
            {
                return false;
            }

            return root.TryGetProperty("kty", out var kty) && kty.GetString() == "RSA"
                && root.TryGetProperty("alg", out var alg) && alg.GetString() == "RS256"
                && root.TryGetProperty("kid", out var kid) && kid.GetString() == expectedKid
                && root.TryGetProperty("n", out var n) && !string.IsNullOrWhiteSpace(n.GetString())
                && root.TryGetProperty("e", out var e) && !string.IsNullOrWhiteSpace(e.GetString());
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static EventKeyRecord ReadRecord(NpgsqlDataReader reader) =>
        new(
            reader.GetString(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetFieldValue<DateTimeOffset>(4),
            reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5),
            reader.IsDBNull(6) ? null : reader.GetFieldValue<DateTimeOffset>(6),
            reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7));

    private static string FormatOutcome(string action, string keyId, string actor)
    {
        var raw = $"{action}:{keyId}:{actor.Trim()}";
        return raw.Length <= 120 ? raw : raw[..120];
    }
}
