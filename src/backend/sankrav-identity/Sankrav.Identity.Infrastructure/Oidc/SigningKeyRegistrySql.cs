using Npgsql;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Oidc;

internal static class SigningKeyRegistrySql
{
    public const string SelectColumns =
        "key_id, algorithm, state, created_at_utc, state_changed_at_utc, activated_at_utc, retired_at_utc, denied_at_utc, verified_at_utc";

    public const string ListAll =
        $"SELECT {SelectColumns} FROM public.identity_key_references ORDER BY created_at_utc, key_id";

    public const string MarkVerified = """
        UPDATE public.identity_key_references
        SET verified_at_utc = COALESCE(verified_at_utc, @now)
        WHERE key_id = ANY(@key_ids) AND verified_at_utc IS NULL;
        """;

    public const string BootstrapIfEmpty = """
        INSERT INTO public.identity_key_references
          (key_id, algorithm, state, created_at_utc, state_changed_at_utc, activated_at_utc)
        SELECT @key_id, 'RS256', 'Current', @now, @now, @now
        WHERE NOT EXISTS (SELECT 1 FROM public.identity_key_references)
        ON CONFLICT (key_id) DO NOTHING;
        """;

    public const string InsertNext = $"""
        WITH inserted AS (
          INSERT INTO public.identity_key_references
            (key_id, algorithm, state, created_at_utc, state_changed_at_utc, verified_at_utc)
          VALUES (@key_id, 'RS256', 'Next', @now, @now, @now)
          ON CONFLICT (key_id) DO NOTHING
          RETURNING {SelectColumns}
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM inserted
        )
        SELECT {SelectColumns}
        FROM inserted
        CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id);
        """;

    public const string LockNextForPromote = """
        SELECT created_at_utc FROM public.identity_key_references
        WHERE key_id = @key_id AND state = 'Next'
        FOR UPDATE;
        """;

    public const string DemoteCurrent = """
        UPDATE public.identity_key_references
        SET state = 'Previous', state_changed_at_utc = @now, retired_at_utc = COALESCE(retired_at_utc, @now)
        WHERE state = 'Current';
        """;

    public const string PromoteLockedNext = $"""
        WITH promoted AS (
          UPDATE public.identity_key_references
          SET state = 'Current', state_changed_at_utc = @now, activated_at_utc = COALESCE(activated_at_utc, @now)
          WHERE key_id = @key_id AND state = 'Next'
          RETURNING {SelectColumns}
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM promoted
        )
        SELECT {SelectColumns}
        FROM promoted
        CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id);
        """;

    public const string RetirePrevious = $"""
        WITH updated AS (
          UPDATE public.identity_key_references
          SET state = 'Retired', state_changed_at_utc = @now, retired_at_utc = COALESCE(retired_at_utc, @now)
          WHERE key_id = @key_id AND state = 'Previous' AND (@force OR state_changed_at_utc <= @min_changed)
          RETURNING {SelectColumns}
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM updated
        )
        SELECT {SelectColumns}
        FROM updated
        CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id);
        """;

    public const string DenyKey = $"""
        WITH denied AS (
          UPDATE public.identity_key_references
          SET state = 'Denied', state_changed_at_utc = @now, denied_at_utc = COALESCE(denied_at_utc, @now)
          WHERE key_id = @key_id
          RETURNING {SelectColumns}
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM denied
        )
        SELECT {SelectColumns}
        FROM denied
        CROSS JOIN LATERAL pg_notify('identity_key_registry_changed', key_id);
        """;

    public const string PromoteReplacement = """
        WITH promoted AS (
          UPDATE public.identity_key_references
          SET state = 'Current', state_changed_at_utc = @now, activated_at_utc = COALESCE(activated_at_utc, @now)
          WHERE key_id = @replacement AND state = 'Next'
          RETURNING key_id
        )
        INSERT INTO public.account_audit (actor, method, outcome, recorded)
        SELECT NULL, 'signing_key', left(@outcome, 120), @now FROM promoted;
        """;

    public static string FormatAuditOutcome(string action, string keyId, string? actor)
    {
        var safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
        var raw = $"{action}:{keyId}:{safeActor}";
        return raw.Length <= 120 ? raw : raw[..120];
    }

    public static KeyReferenceRecord ReadRecord(NpgsqlDataReader reader)
    {
        var keyId = reader.GetString(0);
        var alg = reader.GetString(1);
        var state = Enum.Parse<SigningKeyState>(reader.GetString(2), ignoreCase: true);
        var created = reader.GetFieldValue<DateTimeOffset>(3);
        var changed = reader.IsDBNull(4) ? created : reader.GetFieldValue<DateTimeOffset>(4);
        var activated = reader.IsDBNull(5) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(5);
        var retired = reader.IsDBNull(6) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(6);
        var denied = reader.IsDBNull(7) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(7);
        var verified = reader.IsDBNull(8) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(8);
        return KeyReferenceRecord.Hydrate(
            keyId,
            alg,
            state,
            new KeyReferenceTimestamps(created, changed, activated, retired, denied, verified));
    }

    public static (List<string> Ordered, HashSet<string> Denied, KeyReferenceRecord? Active) ResolveKeyOrder(
        IReadOnlyList<KeyReferenceRecord> records,
        SecretStoreOptions settings)
    {
        var byId = records.ToDictionary(r => r.KeyId, StringComparer.Ordinal);
        var deniedIds = new HashSet<string>(StringComparer.Ordinal);
        var activeRecords = new List<KeyReferenceRecord>();
        var publishedIds = new List<string>();

        foreach (var rec in records)
        {
            if (rec.State == SigningKeyState.Denied)
            {
                deniedIds.Add(rec.KeyId);
            }
            else if (rec.State == SigningKeyState.Current)
            {
                activeRecords.Add(rec);
                publishedIds.Add(rec.KeyId);
            }
            else if (rec.State is SigningKeyState.Next or SigningKeyState.Previous)
            {
                publishedIds.Add(rec.KeyId);
            }
        }

        foreach (var extra in settings.ValidationSigningKeyIds)
        {
            var trimmed = extra?.Trim();
            if (!string.IsNullOrEmpty(trimmed)
                && !deniedIds.Contains(trimmed)
                && (!byId.TryGetValue(trimmed, out var existing) || existing.State != SigningKeyState.Retired)
                && !publishedIds.Contains(trimmed, StringComparer.Ordinal))
            {
                publishedIds.Add(trimmed);
            }
        }

        var active = activeRecords.Count == 1 ? activeRecords[0] : null;
        var ordered = publishedIds
            .Where(id => !deniedIds.Contains(id))
            .OrderByDescending(id => active is not null && string.Equals(id, active.KeyId, StringComparison.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .ToList();
        return (ordered, deniedIds, active);
    }
}
