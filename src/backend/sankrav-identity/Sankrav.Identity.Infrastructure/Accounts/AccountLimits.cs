using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Accounts;

internal sealed record Candidate(
    Guid Actor,
    Guid Contact,
    string State,
    string Status,
    long Revision,
    string? Hash,
    bool Protected,
    string? Language = null);

internal sealed record Resolution(bool Allowed, bool Blocked, Candidate? Candidate);

internal sealed class AccountLimits(NpgsqlDataSource database, AccountSecrets secrets, IOptions<AccountOptions> settings)
{
    internal NpgsqlDataSource Database => database;
    internal AccountOptions Settings => settings.Value;
    private static readonly System.Diagnostics.Metrics.Counter<long> Alerts =
        IdentityTelemetry.Meter.CreateCounter<long>("identity.sms.budget.alert");

    internal const string Counters = """
        limits AS (
          SELECT * FROM (VALUES
            (@client, @minute, @clientMax), (@network, @minute, @networkMax),
            (@destination, @minute, @accountMax), ('actor:' || (SELECT actor::text FROM target), @minute, @accountMax),
            (@cooldown, @nextSend, 1), (@hourKey, @hour, @hourMax), (@smsKey, @day, @smsMax)
          ) AS entries(bucket,deadline,maximum) WHERE bucket IS NOT NULL
        ), counted AS (
          INSERT INTO account_limit(bucket,until_at,hits)
          SELECT bucket,deadline,1 FROM limits ORDER BY bucket
          ON CONFLICT(bucket) DO UPDATE SET
            hits=CASE WHEN account_limit.until_at<=@now THEN 1 ELSE account_limit.hits+1 END,
            until_at=CASE WHEN account_limit.until_at<=@now THEN excluded.until_at ELSE account_limit.until_at END
          RETURNING bucket,hits
        ), gate AS (
          SELECT bool_and(hits<=maximum) AND (@smsKey IS NULL OR EXISTS (
            SELECT FROM identity_feature_switches WHERE name='sms_delivery' AND enabled)) AS allowed,
            coalesce(bool_or(bucket=@smsKey AND hits=greatest(1,maximum*8/10)),false) AS alert
          FROM counted JOIN limits USING(bucket)
        )
        """;

    private const string Resolve = """
        WITH target AS MATERIALIZED (
          SELECT c.actor,c.id,c.state,u."Status",u.security_revision,u."PasswordHash",u."ProtectedRecovery",u."Language"
          FROM account_contact c JOIN "AspNetUsers" u ON u."Id"=c.actor
          WHERE c.kind=@kind AND c.normalized=@value AND c.purpose='login' AND (c.state='verified' OR c.state='pending')
          ORDER BY c.state DESC LIMIT 1
        ),
        """ + Counters + """
        SELECT allowed,alert,EXISTS(SELECT FROM account_quarantine WHERE kind=@kind AND normalized=@value),target.*
        FROM gate LEFT JOIN target ON true
        """;

    internal async Task<Resolution> ResolveAsync(
        Destination destination,
        RequestOrigin origin,
        DateTimeOffset now,
        bool sending,
        CancellationToken token)
    {
        await using var cmd = database.CreateCommand(Resolve);
        Bind(cmd, destination.Normalized, origin, now, sending ? destination.Kind : null);
        cmd.Parameters.AddWithValue("kind", destination.Kind);
        cmd.Parameters.AddWithValue("value", destination.Normalized);
        await using var reader = await cmd.ExecuteReaderAsync(token);
        await reader.ReadAsync(token);
        if (reader.GetBoolean(1))
        {
            Alerts.Add(1);
        }

        var candidate = reader.IsDBNull(3) ? null : new Candidate(
            reader.GetGuid(3),
            reader.GetGuid(4),
            reader.GetString(5),
            reader.GetString(6),
            reader.GetInt64(7),
            reader.IsDBNull(8) ? null : reader.GetString(8),
            reader.GetBoolean(9),
            reader.IsDBNull(10) ? null : reader.GetString(10));
        return new Resolution(reader.GetBoolean(0), reader.GetBoolean(2), candidate);
    }

    internal void Bind(NpgsqlCommand cmd, string key, RequestOrigin origin, DateTimeOffset now, string? sending)
    {
        var config = settings.Value;
        var digest = Convert.ToHexString(secrets.Digest("destination", key));
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("client", "client:" + Convert.ToHexString(secrets.Digest("client", origin.Client)));
        p.AddWithValue("network", "network:" + Convert.ToHexString(secrets.Digest("network", origin.Network)));
        p.AddWithValue("destination", "destination:" + digest);
        p.AddWithValue("minute", now.AddMinutes(1));
        p.AddWithValue("hour", now.AddHours(1));
        p.AddWithValue("day", now.UtcDateTime.Date.AddDays(1));
        p.AddWithValue("clientMax", config.ClientPerMinute);
        p.AddWithValue("networkMax", config.NetworkPerMinute);
        p.AddWithValue("accountMax", config.AccountPerMinute);
        p.AddWithValue("hourMax", config.HourlySends);
        p.AddWithValue("smsMax", config.SmsPerDay);
        p.AddWithValue("nextSend", now.AddSeconds(config.CooldownSeconds));
        p.AddWithValue("cooldown", NpgsqlTypes.NpgsqlDbType.Text, sending is null ? DBNull.Value : "cool:" + digest);
        p.AddWithValue("hourKey", NpgsqlTypes.NpgsqlDbType.Text, sending is null ? DBNull.Value : "hour:" + digest);
        p.AddWithValue("smsKey", NpgsqlTypes.NpgsqlDbType.Text, sending == "phone" ? "sms" : DBNull.Value);
    }
}
