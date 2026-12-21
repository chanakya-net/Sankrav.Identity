using Npgsql;

namespace Sankrav.Identity.Admin;

internal static class Rollout
{
    internal static bool Controlled(string feature) => feature is
        "passkeys" or "recovery_activation" or "closure_processing" or "mfa_customer_mandatory";

    internal static async Task<bool> ApplyAsync(
        NpgsqlConnection conn, OperatorContext actor, PlatformChange change, DateTimeOffset now, CancellationToken ct)
    {
        if (!OperatorContext.ValidReason(change.Reason))
        {
            return false;
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT pg_advisory_xact_lock(501648984)";
        await cmd.ExecuteNonQueryAsync(ct);
        if (change.Action is "request-on" or "request-off")
        {
            return await RequestAsync(conn, actor, change, ct);
        }
        if (change.Action is not ("approve" or "reject" or "cancel") || !Guid.TryParseExact(change.Version, "D", out var id))
        {
            return false;
        }
        cmd.CommandText = """
            SELECT d.base,d.enable,d.evidence,d.proposer,a.version=d.proposer_version AND a.state='active'
              AND 'settings.manage'=ANY(a.grants) AND 'settings.read'=ANY(a.grants) AND '*'=ANY(a.product_scopes)
              AND d.created>clock_timestamp()-interval '24 hours'
            FROM admin.rollout d JOIN admin.operator_account a ON a.id=d.proposer
            WHERE d.id=$1 AND d.feature=$2 AND d.outcome IS NULL FOR SHARE OF a FOR UPDATE OF d
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(change.Id);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct) || (reader.GetGuid(3) == actor.Id) != (change.Action == "cancel")
            || change.Action == "approve" && !reader.GetBoolean(4))
        {
            return false;
        }
        var update = change with
        {
            Action = reader.GetBoolean(1) ? "enable" : "disable",
            Version = reader.GetString(0),
            Reason = reader.GetString(2) + " " + change.Reason.Trim()
        };
        await reader.CloseAsync();
        if (change.Action == "approve" && !await new PlatformWrite(conn, update, actor.Name, now).SetSwitchAsync(ct))
        {
            return false;
        }
        cmd.CommandText = """
            UPDATE admin.rollout SET reviewer=$3,reviewed=clock_timestamp(),outcome=$4,decision_reason=$5
            WHERE id=$1 AND feature=$2 AND outcome IS NULL
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(change.Action);
        cmd.Parameters.AddWithValue(change.Reason.Trim());
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    private static async Task<bool> RequestAsync(NpgsqlConnection conn, OperatorContext actor, PlatformChange change, CancellationToken ct)
    {
        if (change.Replacement is not { Length: >= 4 and <= 100 } evidence ||
            !evidence.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))
        {
            return false;
        }
        const string sql = """
            INSERT INTO admin.rollout(id,feature,base,enable,proposer,proposer_version,reason,evidence)
            SELECT $1,name,$3,$4,$5,$6,$7,$8 FROM public.identity_feature_switches
            WHERE name=$2 AND xmin::text=$3 AND enabled<>$4
            ON CONFLICT DO NOTHING
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        foreach (var value in new object[] { change.OperationId, change.Id, change.Version,
            change.Action == "request-on", actor.Id, actor.Version, change.Reason.Trim(), evidence })
        {
            cmd.Parameters.AddWithValue(value);
        }
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }
}
