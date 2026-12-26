using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class ReceiverTransport(NpgsqlDataSource database, bool allowPublicReceivers)
{
    internal static readonly HttpRequestOptionsKey<string> LogoutClient = new("Sankrav.LogoutClient");

    internal SocketsHttpHandler Create() => new()
    {
        AllowAutoRedirect = false,
        MaxResponseHeadersLength = 16,
        MaxResponseDrainSize = 0,
        UseCookies = false,
        UseProxy = false,
        // Every connection pins a fresh, approved DNS answer to the effective endpoint.
        PooledConnectionLifetime = TimeSpan.Zero,
        MaxConnectionsPerServer = 8,
        ConnectCallback = ConnectAsync,
    };

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "NetworkStream owns the socket on success.")]
    private async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var message = context.InitialRequestMessage;
        var uri = message.RequestUri;
        if (uri == null || uri.Scheme != "https" || uri.HostNameType != UriHostNameType.Dns
            || uri.IsLoopback || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0
            || !string.Equals(uri.DnsSafeHost, context.DnsEndPoint.Host, StringComparison.OrdinalIgnoreCase)
            || uri.Port != context.DnsEndPoint.Port || message.Headers.Authorization?.Parameter is not { Length: >= 32 } credential)
        {
            throw new HttpRequestException("Receiver route unavailable.");
        }

        var addresses = await Dns.GetHostAddressesAsync(uri.DnsSafeHost, ct);
        message.Options.TryGetValue(LogoutClient, out var client);
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(credential)));
        var approved = await ApprovedAsync(uri.OriginalString, digest, client, ct);
        if (addresses.Length == 0 || addresses.Any(ip => !ReceiverAddress.IsAllowed(ip, allowPublicReceivers) || !approved.Contains(ip)))
        {
            throw new HttpRequestException("Receiver route unavailable.");
        }

        var address = addresses[0];
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, uri.Port), ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async Task<HashSet<IPAddress>> ApprovedAsync(string endpoint, string digest, string? client, CancellationToken ct)
    {
        const string sql = """
            SELECT c.approved_addresses FROM identity_client_registrations r
            JOIN identity_client_capabilities c USING(client_id)
            JOIN identity_products p USING(product)
            JOIN identity_effective_credentials k ON k.name='identity--event-delivery--' || p.product
            WHERE k.digest=$1 AND (
                ($3='' AND p.event_endpoint=$2 AND r.event_endpoint_uri=$2) OR
                ($3<>'' AND r.client_id=$3 AND r.backchannel_logout_uri=$2
                  AND NOT EXISTS (SELECT FROM identity_delivery_controls
                                  WHERE scope_kind='client_logout' AND scope_key=$3 AND NOT enabled)))
            """;
        await using var command = database.CreateCommand(sql);
        command.Parameters.AddWithValue(digest);
        command.Parameters.AddWithValue(endpoint);
        command.Parameters.AddWithValue(client ?? "");
        await using var rows = await command.ExecuteReaderAsync(ct);
        HashSet<IPAddress>? result = null;
        while (await rows.ReadAsync(ct))
        {
            var addresses = rows.GetFieldValue<string[]>(0).Select(IPAddress.Parse);
            if (result == null)
            {
                result = addresses.ToHashSet();
            }
            else
            {
                result.IntersectWith(addresses);
            }
        }
        return result ?? [];
    }
}
