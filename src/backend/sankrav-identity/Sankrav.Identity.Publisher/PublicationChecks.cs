using System.Net;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Publisher;

internal sealed class PublicationChecks(IConfiguration config, IRegistrationNetworkTransport transport)
{

    internal async Task ProbeAsync(Authorized request, List<Check> checks, CancellationToken ct)
    {
        var app = request.Candidate.Registration;
        var routes = app.RedirectUris.Concat(app.LogoutUris);
        if (request.Candidate.Invitations)
        {
            routes = routes.Append(new Uri(new Uri(app.RedirectUris[0]), "/join").AbsoluteUri);
        }
        var target = request.Target;
        var planned = new List<(Uri Endpoint, IPAddress Address)>();
        var privateRoutes = request.SiblingLogouts.Append(app.EventEndpointUri!).Append(app.BackchannelLogoutUri!).Distinct();
        foreach (var route in routes.Select(x => (Url: x, Receiver: false)).Concat(privateRoutes.Select(x => (Url: x, Receiver: true))))
        {
            var uri = new Uri(route.Url);
            var origin = uri.GetLeftPart(UriPartial.Authority);
            var owners = route.Receiver ? [target.ReceiverOrigin] : target.PublicOrigins;
            if (!owners.Contains(origin, StringComparer.Ordinal) || route.Url != origin + uri.AbsolutePath
                || uri.UserInfo.Length != 0 || uri.AbsolutePath.StartsWith("//", StringComparison.Ordinal))
            {
                throw new Blocked("Address ownership changed. Ask the owner to renew the directory entry.");
            }
            var addresses = route.Receiver ? target.ApprovedAddresses : target.PublicAddresses;
            if (!route.Receiver && target.OriginIps.Length > 0)
            {
                if (target.OriginIps.Length != owners.Length)
                {
                    throw new Blocked("The reviewed public address mapping changed. Review the server again.");
                }
                addresses = target.OriginIps[Array.IndexOf(owners, origin)].Split(',');
            }
            var allowed = addresses.Select(IPAddress.Parse).ToHashSet();
            var answers = await transport.ResolveAsync(uri.DnsSafeHost, ct);
            if (answers.Length == 0 || answers.Any(ip => !allowed.Contains(ip)))
            {
                throw new Blocked("DNS differs from the approved address set. Ask the network owner to correct DNS.");
            }
            planned.Add((uri, answers[0]));
        }
        checks.Add(new("Ownership", true, target.Evidence));
        foreach (var route in planned)
        {
            if (!await transport.ProbeAsync(route.Endpoint, route.Address, ct))
            {
                throw new Blocked("The server rejected an endpoint check. Verify TLS and the reviewed paths.");
            }
        }
        checks.Add(new("Network", true, "Confirmed pinned HTTPS routes."));
    }

    internal async Task<bool> ReadersAsync(
        NpgsqlConnection db, Authorized request, string versions, CancellationToken ct)
    {
        const string sql = """
            SELECT b.acknowledged_at>clock_timestamp()-interval '30 seconds'
              AND (SELECT count(*) FROM identity_registry_observations WHERE kind='host') >= $3
              AND (SELECT count(*) FROM identity_registry_observations WHERE kind='worker') >= $4
              AND NOT EXISTS (
                SELECT FROM identity_registry_observations o LEFT JOIN identity_reader_proofs p
                  ON p.candidate_id=b.candidate_id AND p.kind=o.kind AND p.instance=o.instance
                WHERE p.instance IS NULL OR p.observed_at < clock_timestamp()-interval '30 seconds')
            FROM identity_bindings b WHERE b.candidate_id=$1 AND b.versions=$2::jsonb AND NOT b.active AND b.generation=0
            FOR UPDATE OF b
            """;
        await using var cmd = new NpgsqlCommand(sql, db);
        cmd.Parameters.AddWithValue(request.Job.Draft);
        cmd.Parameters.AddWithValue(versions);
        AddCounts(cmd);
        return await cmd.ExecuteScalarAsync(ct) is true;
    }

    internal void AddCounts(NpgsqlCommand cmd)
    {
        cmd.Parameters.AddWithValue(Math.Max(1, config.GetValue("Publishing:HostCount", 1)));
        cmd.Parameters.AddWithValue(Math.Max(1, config.GetValue("Publishing:WorkerCount", 1)));
    }
}
