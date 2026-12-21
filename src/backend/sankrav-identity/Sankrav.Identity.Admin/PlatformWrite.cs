using Npgsql;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Admin;

internal sealed class PlatformWrite(NpgsqlConnection connection, PlatformChange change, string actor, DateTimeOffset now)
{
    internal async Task<bool> SetClientAsync(CancellationToken ct)
    {
        if (change.Action is not ("enable" or "disable" or "hold" or "release"))
        {
            return false;
        }
        await using var cmd = connection.CreateCommand();
        var column = change.Action is "hold" or "release" ? "admission_held" : "disabled";
        cmd.CommandText = $"""
            WITH changed AS (
              UPDATE identity_client_registrations SET {column}=$1, updated_by=$2, updated_at_utc=$3,
                service_retained_during_publication=CASE WHEN $7 THEN service_retained_during_publication ELSE false END
              WHERE client_id=$4 AND xmin::text=$5
                AND ({column}<>$1 OR ($1 AND NOT $7 AND service_retained_during_publication))
                AND ($7 OR $1 OR management_authority='seed' OR EXISTS (
                  SELECT 1 FROM public.identity_registration_activations a
                  WHERE a.client_id=$4 AND a.revision=identity_client_registrations.active_revision))
              RETURNING client_id
            ), audit AS (
              INSERT INTO account_audit(actor,method,outcome,recorded)
              SELECT NULL,'client_registry',left($6,120),$3 FROM changed
            )
            SELECT client_id FROM changed CROSS JOIN LATERAL pg_notify('identity_client_registry_changed',client_id)
            """;
        cmd.Parameters.AddWithValue(change.Action is "disable" or "hold");
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(now);
        cmd.Parameters.AddWithValue(change.Id);
        cmd.Parameters.AddWithValue(change.Version);
        cmd.Parameters.AddWithValue($"{change.Action}:{change.Id}");
        cmd.Parameters.AddWithValue(column == "admission_held");
        return await cmd.ExecuteScalarAsync(ct) is string;
    }

    internal async Task<bool> SetSwitchAsync(CancellationToken ct)
    {
        if (!Rollout.Controlled(change.Id)
            && change.Id is not ("sms_delivery" or "event_delivery" or "mfa_enrollment_available" or "client_emergency_disable")
            || change.Action is not ("enable" or "disable"))
        {
            return false;
        }
        await using var cmd = connection.CreateCommand();
        // Serialize both MFA settings with rollout approval. The database invariant also covers CLI writers.
        if (change.Id is "mfa_enrollment_available" or "mfa_customer_mandatory")
        {
            cmd.CommandText = "SELECT pg_advisory_xact_lock(501648984)";
            await cmd.ExecuteNonQueryAsync(ct);
        }
        cmd.CommandText = """
            WITH changed AS (
              UPDATE identity_feature_switches SET enabled=$1,updated_by=$2,updated_at_utc=$3
              WHERE name=$4 AND xmin::text=$5 AND enabled<>$1
                AND NOT (name='mfa_enrollment_available' AND NOT $1 AND EXISTS (
                  SELECT 1 FROM identity_feature_switches WHERE name='mfa_customer_mandatory' AND enabled))
                AND NOT (name='mfa_customer_mandatory' AND $1 AND NOT EXISTS (
                  SELECT 1 FROM identity_feature_switches WHERE name='mfa_enrollment_available' AND enabled))
              RETURNING name,enabled
            )
            INSERT INTO identity_feature_switch_audits(id,switch_name,previous_value,new_value,actor,reason,occurred_at_utc)
            SELECT gen_random_uuid(),name,NOT enabled,enabled,$2,$6,$3 FROM changed
            RETURNING CASE WHEN switch_name='event_delivery' THEN pg_notify('identity_event_outbox_ready','control_changed') END
            """;
        cmd.Parameters.AddWithValue(change.Action == "enable");
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(now);
        cmd.Parameters.AddWithValue(change.Id);
        cmd.Parameters.AddWithValue(change.Version);
        cmd.Parameters.AddWithValue(change.Reason.Trim());
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    internal async Task<bool> DeliveryAsync(CancellationToken ct)
    {
        var parts = change.Id.Split(':', 2);
        if (parts.Length != 2 || parts[0] is not ("product_events" or "client_logout")
            || parts[1].Length is < 1 or > 128 || !await LockControlAsync(parts[0], parts[1], ct))
        {
            return false;
        }
        if (change.Action == "replay" && parts[0] == "product_events")
        {
            return await ReplayAsync(parts[1], ct);
        }
        if (change.Action is not ("resume" or "pause"))
        {
            return false;
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = EventOutboxAdminStore.UpsertControlSql;
        cmd.Parameters.AddWithValue("scope_kind", parts[0]);
        cmd.Parameters.AddWithValue("scope_key", parts[1]);
        cmd.Parameters.AddWithValue("enabled", change.Action == "resume");
        cmd.Parameters.AddWithValue("actor", actor);
        cmd.Parameters.AddWithValue("reason", change.Reason.Trim());
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("audit_outcome", Outcome());
        return await cmd.ExecuteScalarAsync(ct) is string;
    }

    private async Task<bool> LockControlAsync(string kind, string target, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT client_id FROM identity_client_registrations
            WHERE ($1='product_events' AND product=$2)
               OR ($1='client_logout' AND client_id=$2 AND backchannel_logout_uri IS NOT NULL)
            ORDER BY client_id LIMIT 1 FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(kind);
        cmd.Parameters.AddWithValue(target);
        if (await cmd.ExecuteScalarAsync(ct) is null)
        {
            return false;
        }
        cmd.CommandText = "SELECT xmin::text FROM identity_delivery_controls WHERE scope_kind=$1 AND scope_key=$2 FOR UPDATE";
        return (await cmd.ExecuteScalarAsync(ct) as string ?? "0") == change.Version;
    }

    private async Task<bool> ReplayAsync(string product, CancellationToken ct)
    {
        if (change.From is not long start || change.To is not long end || start < 1 || end < start || end - start >= 500)
        {
            return false;
        }
        await using var cmd = connection.CreateCommand();
        // The shared statement locks the bounded range and enforces continuity, lease and origin checks.
        cmd.Parameters.AddWithValue("product", product);
        cmd.Parameters.AddWithValue("from_position", start);
        cmd.Parameters.AddWithValue("to_position", end);
        cmd.CommandText = EventOutboxAdminStore.ReplaySql;
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("audit_outcome", Outcome());
        return await cmd.ExecuteScalarAsync(ct) is int affected && affected == end - start + 1;
    }

    private string Outcome()
    {
        var value = $"{change.Action}:{change.Id}:{actor}";
        return value[..Math.Min(value.Length, 120)];
    }
}
