using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Npgsql;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class ReceiverStreamingTests
{
    [Theory]
    [InlineData(200, true)]
    [InlineData(200, false)]
    [InlineData(400, false)]
    public async Task UnfinishedChunkedBodiesDoNotHoldTheConnection(int status, bool readReceipt)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var key = ECDsa.Create();
        var csr = new CertificateRequest("CN=receiver.test", key, HashAlgorithmName.SHA256);
        var now = DateTimeOffset.UtcNow;
        using var certificate = csr.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
        await using var source = NpgsqlDataSource.Create("Host=localhost");
        using var handler = new ReceiverTransport(source, false).Create();
        ConfigureFixture(handler, listener, certificate);
        using var client = new HttpClient(handler, disposeHandler: false);
        var serve = ServeAsync(listener, certificate, status, readReceipt, deadline.Token);
        using (var response = await client.GetAsync("https://receiver.test", HttpCompletionOption.ResponseHeadersRead, deadline.Token))
        {
            Assert.Equal(status, (int)response.StatusCode);
            if (readReceipt)
            {
                Assert.Empty(await ReceiverReceipt.ReadAsync(response.Content, deadline.Token));
            }
        }

        await serve;
    }

    private static void ConfigureFixture(SocketsHttpHandler handler, TcpListener listener, X509Certificate2 certificate)
    {
        handler.ConnectCallback = async (_, ct) =>
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(listener.LocalEndpoint, ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        };
        handler.SslOptions.RemoteCertificateValidationCallback = (_, remote, _, _) => certificate.Equals(remote);
    }

    private static async Task ServeAsync(
        TcpListener listener, X509Certificate2 certificate, int status, bool sendBody, CancellationToken ct)
    {
        using var peer = await listener.AcceptTcpClientAsync(ct);
        await using var stream = new SslStream(peer.GetStream());
        await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, ct);
        using var reader = new StreamReader(stream, leaveOpen: true);
        while (await reader.ReadLineAsync(ct) is { Length: > 0 })
        {
        }

        var headers = $"HTTP/1.1 {status} Response\r\nTransfer-Encoding: chunked\r\n\r\n100000\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(headers), ct);
        if (sendBody)
        {
            await stream.WriteAsync(new byte[ReceiverReceipt.MaxBytes + 1], ct);
        }

        Assert.Equal(0, await stream.ReadAsync(new byte[1], ct));
    }
}
