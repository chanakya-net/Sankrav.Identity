using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Oidc;

namespace Sankrav.Identity.Admin;

internal sealed class KeyChanges(
    NpgsqlConnection connection,
    NpgsqlTransaction transaction,
    PlatformChange change,
    string actor,
    DateTimeOffset now)
{
    private const string InsertUnverified = """
        WITH inserted AS (
          INSERT INTO identity_key_references(key_id,algorithm,state,created_at_utc,state_changed_at_utc)
          SELECT @key_id,'RS256','Next',@now,@now
          WHERE NOT EXISTS (SELECT FROM identity_key_references WHERE state='Next')
          ON CONFLICT DO NOTHING RETURNING key_id
        ), audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded)
          SELECT NULL,'signing_key',left(@outcome,120),@now FROM inserted
        )
        SELECT key_id FROM inserted CROSS JOIN LATERAL pg_notify('identity_key_registry_changed',key_id)
        """;

    private sealed record Slot(string State, string Version, bool Ready);
    private bool Events => change.Id.StartsWith("event:", StringComparison.Ordinal);
    private string KeyId => change.Id[(change.Id.IndexOf(':') + 1)..];

    internal async Task<bool> ApplyAsync(CancellationToken ct)
    {
        if ((!Events && !change.Id.StartsWith("oidc:", StringComparison.Ordinal))
            || KeyId.Length is < 1 or > 64 || KeyId.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-')))
        {
            return false;
        }
        var keys = await LockRegistryAsync(ct);
        if (change.Action == "register-next")
        {
            return change.Version == "new" && !keys.Values.Any(k => k.State == "Next") && await RegisterAsync(ct);
        }
        if (!keys.TryGetValue(KeyId, out var slot) || slot.Version != change.Version)
        {
            return false;
        }
        return change.Action switch
        {
            "retire" when slot.State == "Previous" =>
                await ExecuteAsync(Events ? EventSigningKeyStore.RetirePreviousSql : SigningKeyRegistrySql.RetirePrevious, KeyId, ct),
            "promote" when slot.State == "Next" && slot.Ready && !keys.Values.Any(k => k.State == "Previous")
                => await PromoteAsync(KeyId, true, ct),
            "deny" when slot.State is "Next" or "Previous" => await DenyAsync(ct),
            "deny" when slot.State == "Current" && change.Replacement is { } replacement
                && keys.TryGetValue(replacement, out var next) && next is { State: "Next", Ready: true }
                => await DenyAsync(ct) && await PromoteAsync(replacement, false, ct),
            _ => false
        };
    }

    private async Task<Dictionary<string, Slot>> LockRegistryAsync(CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = Events
            ? """
              SELECT key_id,state,xmin::text,created_at_utc <= $1 FROM identity_event_key_references
              WHERE state IN ('Current','Previous','Next') ORDER BY key_id FOR UPDATE
              """
            : """
              SELECT key_id,state,xmin::text,created_at_utc <= $1 AND verified_at_utc IS NOT NULL
              FROM identity_key_references WHERE state IN ('Current','Previous','Next') ORDER BY key_id FOR UPDATE
              """;
        cmd.Parameters.AddWithValue(now.AddHours(-24));
        var result = new Dictionary<string, Slot>(StringComparer.Ordinal);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            result.Add(reader.GetString(0), new Slot(reader.GetString(1), reader.GetString(2), reader.GetBoolean(3)));
        }
        return result;
    }

    private async Task<bool> RegisterAsync(CancellationToken ct)
    {
        if (!Events)
        {
            return change.PublicJwk is null && await ExecuteAsync(InsertUnverified, KeyId, ct);
        }
        if (change.PublicJwk is not { Length: > 0 and <= 4096 } jwk || !PublicKeyOnly(jwk, KeyId))
        {
            return false;
        }
        return await ExecuteAsync(EventSigningKeyStore.InsertNextSql, KeyId, ct);
    }

    internal static bool PublicKeyOnly(string jwk, string keyId)
    {
        try
        {
            using var document = JsonDocument.Parse(jwk, new JsonDocumentOptions { AllowDuplicateProperties = false });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Any(property =>
                property.Name is not ("n" or "e" or "use" or "alg" or "kid" or "kty")
                || property.Value.ValueKind != JsonValueKind.String)
                || !EventSigningKeyStore.IsValidPublicJwk(jwk, keyId)
                || (root.TryGetProperty("use", out var use) && use.GetString() != "sig"))
            {
                return false;
            }
            using var key = RSA.Create();
            key.ImportParameters(new RSAParameters
            {
                Modulus = WebEncoders.Base64UrlDecode(root.GetProperty("n").GetString() ?? ""),
                Exponent = WebEncoders.Base64UrlDecode(root.GetProperty("e").GetString() ?? "")
            });
            return key.KeySize >= 2048;
        }
        catch (Exception ex) when (ex is JsonException or CryptographicException or FormatException or ArgumentException)
        {
            return false;
        }
    }

    private async Task<bool> PromoteAsync(string key, bool demote, CancellationToken ct)
    {
        if (demote)
        {
            if (Events)
            {
                await EventSigningKeyStore.DemoteCurrentInTxAsync(connection, transaction, now, ct);
            }
            else
            {
                await using var cmd = new NpgsqlCommand(SigningKeyRegistrySql.DemoteCurrent, connection, transaction);
                cmd.Parameters.AddWithValue("now", now);
                await cmd.ExecuteNonQueryAsync(ct);
            }
        }
        return Events
            ? await EventSigningKeyStore.PromoteLockedNextInTxAsync(connection, transaction, key, now, $"promote:{key}:{actor}", ct)
                is not null
            : await ExecuteAsync(SigningKeyRegistrySql.PromoteLockedNext, key, ct);
    }

    private async Task<bool> DenyAsync(CancellationToken ct) => Events
        ? await EventSigningKeyStore.DenyKeyInTxAsync(connection, transaction, KeyId, now, actor, ct) is not null
        : await ExecuteAsync(SigningKeyRegistrySql.DenyKey, KeyId, ct);

    private async Task<bool> ExecuteAsync(string sql, string key, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(sql, connection, transaction);
        cmd.Parameters.AddWithValue("key_id", key);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("force", false);
        cmd.Parameters.AddWithValue("min_changed", now.AddHours(-24));
        cmd.Parameters.AddWithValue("outcome", $"{change.Action}:{key}:{actor}");
        if (change.PublicJwk is not null)
        {
            cmd.Parameters.AddWithValue("public_jwk", change.PublicJwk);
        }
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }
}
