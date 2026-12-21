using System.Net;
using System.Net.Sockets;

namespace Sankrav.Identity.Application.Publishing;

public interface IRegistrationNetworkTransport
{
    Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct);
    Task<bool> ProbeAsync(Uri uri, IPAddress address, CancellationToken ct);
}

public sealed class RegistrationNetworkTransport : IRegistrationNetworkTransport
{
    public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct) => Dns.GetHostAddressesAsync(host, ct);

    public async Task<bool> ProbeAsync(Uri uri, IPAddress address, CancellationToken ct)
    {
        using var transport = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(4),
            ConnectCallback = async (context, cancellationToken) =>
            {
                if (!string.Equals(context.DnsEndPoint.Host, uri.DnsSafeHost, StringComparison.OrdinalIgnoreCase)
                    || context.DnsEndPoint.Port != uri.Port)
                {
                    throw new InvalidOperationException("Probe destination changed.");
                }
                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(address, uri.Port), cancellationToken);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
        using var client = new HttpClient(transport) { Timeout = TimeSpan.FromSeconds(5) };
        using var request = new HttpRequestMessage(HttpMethod.Head, uri);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        return response.IsSuccessStatusCode || response.StatusCode is HttpStatusCode.Unauthorized
            or HttpStatusCode.Forbidden or HttpStatusCode.MethodNotAllowed;
    }

}
