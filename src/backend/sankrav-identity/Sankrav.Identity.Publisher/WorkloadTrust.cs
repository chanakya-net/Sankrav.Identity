using System.Net;
using System.Text.RegularExpressions;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Publisher;

internal sealed record Attestation(
    string Workload, string Owner, string Environment, string[] PublicOrigins, string ReceiverOrigin,
    string[] ApprovedAddresses, string[] PublicAddresses, string Evidence, DateTimeOffset ExpiresAt, string Certificate)
{
    internal string[] OriginIps { get; init; } = [];
}

internal static partial class WorkloadTrust
{
    [GeneratedRegex("^[A-Za-z0-9 ._-]{2,90}\\z")]
    private static partial Regex OwnerPattern();

    [GeneratedRegex("^[A-Za-z0-9._-]{4,120}\\z")]
    internal static partial Regex EvidencePattern();

    [GeneratedRegex("^[a-z0-9][a-z0-9.-]{1,89}\\z")]
    private static partial Regex WorkloadPattern();

    [GeneratedRegex("^[A-F0-9]{64}\\z")]
    private static partial Regex CertificatePattern();

    internal static bool IsPrincipal(HttpContext context, IConfiguration config, string role) =>
        context.Items["fingerprint"] is string pin && pin == config[$"Publishing:{role}Certificate"];

    internal static async Task<IResult> EnrollAsync(
        HttpContext context, Attestation data, NpgsqlDataSource db, IConfiguration config)
    {
        if (!IsPrincipal(context, config, "Directory"))
        {
            return Results.Unauthorized();
        }
        if (!Valid(data, config))
        {
            return Results.BadRequest();
        }
        const string sql = """
            WITH registered AS (
              INSERT INTO identity_workload_directory(workload,owner,environment,public_origins,receiver_origin,
                approved_addresses,public_addresses,version,evidence,expires_at,certificate,origin_ips)
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
              ON CONFLICT(workload) DO UPDATE SET public_origins=excluded.public_origins,
                receiver_origin=excluded.receiver_origin,approved_addresses=excluded.approved_addresses,
                public_addresses=excluded.public_addresses,version=excluded.version,evidence=excluded.evidence,
                expires_at=excluded.expires_at,origin_ips=excluded.origin_ips
              WHERE cardinality(identity_workload_directory.origin_ips)=0
                AND identity_workload_directory.certificate=excluded.certificate
                AND identity_workload_directory.owner=excluded.owner AND identity_workload_directory.environment=excluded.environment
              RETURNING version
            ) INSERT INTO identity_publication_history(outcome,detail)
              SELECT 'directory.attested',version::text FROM registered
            """;
        var version = Guid.NewGuid();
        await using var conn = await db.OpenConnectionAsync(context.RequestAborted);
        await using var tx = await conn.BeginTransactionAsync(context.RequestAborted);
        await using var guard = new NpgsqlCommand("SELECT pg_advisory_xact_lock(501648983)", conn);
        await guard.ExecuteNonQueryAsync(context.RequestAborted);
        await using var cmd = new NpgsqlCommand(sql, conn);
        foreach (var value in new object[] { data.Workload, data.Owner, data.Environment, data.PublicOrigins,
            data.ReceiverOrigin, data.ApprovedAddresses, data.PublicAddresses, version, data.Evidence,
            data.ExpiresAt.ToUniversalTime(), data.Certificate, data.OriginIps })
        {
            cmd.Parameters.AddWithValue(value);
        }
        if (await cmd.ExecuteNonQueryAsync(context.RequestAborted) != 1)
        {
            return Results.Conflict();
        }
        await tx.CommitAsync(context.RequestAborted);
        return Results.Ok(new { version });
    }

    internal static bool Valid(Attestation data, IConfiguration config)
    {
        var now = DateTimeOffset.UtcNow;
        return data.Environment == config["Publishing:Environment"] && data.ExpiresAt > now && data.ExpiresAt <= now.AddDays(90)
            && CertificatePattern().IsMatch(data.Certificate ?? "")
            && data.Certificate != config["Publishing:DirectoryCertificate"]
            && data.Certificate != config["Publishing:RehearsalCertificate"]
            && WorkloadPattern().IsMatch(data.Workload ?? "")
            && EvidencePattern().IsMatch(data.Evidence ?? "")
            && OwnerPattern().IsMatch(data.Owner ?? "")
            && data.PublicOrigins is { Length: > 0 and <= 12 } && data.PublicOrigins.All(o => Origin(o, config))
            && data.PublicOrigins.Distinct(StringComparer.Ordinal).Count() == data.PublicOrigins.Length
            && Origin(data.ReceiverOrigin, config) && !data.PublicOrigins.Contains(data.ReceiverOrigin, StringComparer.Ordinal)
            && Addresses(data.ApprovedAddresses, config["Publishing:ReceiverNetwork"])
            && data.ApprovedAddresses.All(ip => ReceiverAddress.IsAllowed(IPAddress.Parse(ip), AllowsPublicReceivers(config)))
            && Addresses(data.PublicAddresses, config["Publishing:PublicNetwork"])
            && ValidPins(data);
    }

    /// <summary>Worker has the matching setting SessionsEvents:AllowPublicReceivers.</summary>
    internal static bool AllowsPublicReceivers(IConfiguration config) => config.GetValue("Publishing:AllowPublicReceivers", false);

    private static bool ValidPins(Attestation data) =>
        data.OriginIps != null
        && (data.OriginIps.Length == 0 && data.PublicOrigins.Length == 1
            || data.OriginIps.Length == data.PublicOrigins.Length && data.OriginIps.All(row => !string.IsNullOrWhiteSpace(row))
            && data.OriginIps.SelectMany(row => row.Split(',')).ToHashSet(StringComparer.Ordinal).SetEquals(data.PublicAddresses));

    private static bool Origin(string value, IConfiguration config) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == "https" && uri.HostNameType == UriHostNameType.Dns
        && uri.UserInfo.Length == 0 && uri.IsDefaultPort && value == uri.GetLeftPart(UriPartial.Authority)
        && config["Publishing:Zone"] is { Length: > 2 } zone && uri.Host.EndsWith("." + zone, StringComparison.Ordinal);

    private static bool Addresses(string[] values, string? range) =>
        values is { Length: > 0 and <= 32 } && System.Net.IPNetwork.TryParse(range, out var network)
        && values.All(x => IPAddress.TryParse(x, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            && network.Contains(ip) && Safe(ip.GetAddressBytes()));

    private static bool Safe(byte[] ip) =>
        ip[0] is > 0 and < 224 and not 127 && !(ip[0] == 169 && ip[1] == 254)
            && !(ip[0] == 168 && ip[1] == 63 && ip[2] == 129 && ip[3] == 16);
}
