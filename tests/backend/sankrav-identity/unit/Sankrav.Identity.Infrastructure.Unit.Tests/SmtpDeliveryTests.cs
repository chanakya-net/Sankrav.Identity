using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MailKit.Net.Smtp;
using MimeKit;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Delivery;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class SmtpDeliveryTests : IDisposable
{
    private const string Password = "synthetic-relay-password";
    private const string Recipient = "ravi@sankrav.test";
    private readonly string _path = Path.GetTempFileName();
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _timeout = new(TimeSpan.FromSeconds(10));
    private readonly DeliveryMessage _mail =
        DeliveryMessage.CreateEmail(Recipient, "Sankrav invitation", "Synthetic test message", "test", DateTimeOffset.UtcNow).Value;

    private DeliveryOptions CreateSut()
    {
        _listener.Start();
        File.WriteAllText(_path, Password + "\n");
        return new DeliveryOptions
        {
            SmtpHost = "127.0.0.1",
            SmtpPort = ((IPEndPoint)_listener.LocalEndpoint).Port,
            SmtpUsername = "service",
            SmtpPasswordFile = _path,
            ForwardToExternalSinks = true
        };
    }

    [Theory]
    [InlineData(null)]
    [InlineData("StartTls")]
    [InlineData("SslOnConnect")]
    public async Task HostedSmtpRequiresAuthenticatedTlsAndReadsMountedCredentials(string? security)
    {
        var options = CreateSut();
        options.SmtpSecurity = security;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var cert = request.CreateSelfSigned(now.AddMinutes(-1), now.AddMinutes(5));
        using var client = new SmtpClient { ServerCertificateValidationCallback = (_, actual, _, _) => cert.Equals(actual) };
        var server = AcceptSmtpAsync(cert, security == "SslOnConnect", _timeout.Token);
        var submitted = await SmtpDelivery.SubmitAsync(options, _mail, client, _timeout.Token);
        using var received = await server;
        Assert.True(submitted);
        Assert.Equal(Recipient, Assert.Single(received.To.Mailboxes).Address);
        Assert.Equal(options.FromAddress, Assert.Single(received.From.Mailboxes).Address);
        Assert.Null(received.HtmlBody);
        Assert.Contains(_mail.Body, received.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain(Password, received.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InvitationDeliveredOverSmtpIncludesOneTrustedJoinButtonAndTheSamePlainAndHtmlCode()
    {
        var options = CreateSut();
        options.SmtpSecurity = "SslOnConnect";
        options.Issuer = "https://accounts.sankrav.test:8443";
        var url = $"{options.Issuer}/Account/Invitation#{Guid.NewGuid():D}.{new string('A', 43)}";
        var body = $"""
            You have been invited to Example <team> & workshop.

            Open this private link to join:
            {url}

            Invitation code: 01234567

            New to Sankrav? Enter this code once on the create account form to verify this email.
            Already have a Sankrav Account? Use your usual sign-in for this address.
            Your authenticator app provides a separate code if needed.

            This invitation expires at 2026-12-21 00:00:00Z.
            Do not forward this message. Ignore it if you did not expect an invitation.
            """;
        var now = DateTimeOffset.UtcNow;
        var message = DeliveryMessage.CreateEmail(Recipient, "Your Sankrav invitation", body, "test", now).Value;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(now.AddMinutes(-1), now.AddMinutes(5));
        using var client = new SmtpClient { ServerCertificateValidationCallback = (_, actual, _, _) => cert.Equals(actual) };
        var server = AcceptSmtpAsync(cert, true, _timeout.Token);
        Assert.True(await SmtpDelivery.SubmitAsync(options, message, client, _timeout.Token, invitation: true));
        using var received = await server;
        Assert.Equal("multipart/alternative", received.Body!.ContentType.MimeType);
        Assert.Equal(body, received.TextBody!.ReplaceLineEndings("\n").TrimEnd());
        Assert.Contains($"href=\"{url}\"", received.HtmlBody, StringComparison.Ordinal);
        Assert.Contains(">Join</a>", received.HtmlBody, StringComparison.Ordinal);
        Assert.Contains(">01234567<", received.HtmlBody, StringComparison.Ordinal);
        Assert.Contains("Example &lt;team&gt; &amp; workshop", received.HtmlBody, StringComparison.Ordinal);
        Assert.Throws<FormatException>(() => InvitationEmail.Compose("https://foreign.test", body));
        Assert.Throws<FormatException>(() => InvitationEmail.Compose(options.Issuer, body.Replace("01234567", "invalid")));
    }

    [Theory]
    [InlineData("disabled-tls")]
    [InlineData("invalid-port")]
    [InlineData("missing-user")]
    [InlineData("missing-file")]
    [InlineData("inline-header")]
    [InlineData("empty-password")]
    [InlineData("hosted-plaintext")]
    public async Task InvalidSettingsRefuseBeforeOpeningAnySocket(string issue)
    {
        var options = CreateSut();
        switch (issue)
        {
            case "disabled-tls":
                options.SmtpSecurity = "None";
                break;
            case "invalid-port":
                options.SmtpPort = 0;
                break;
            case "missing-user":
                options.SmtpUsername = "";
                break;
            case "missing-file":
                File.Delete(_path);
                break;
            case "inline-header":
                options.FromAddress = "sender@sankrav.test\r\nBcc:other@sankrav.test";
                break;
            case "empty-password":
                await File.WriteAllTextAsync(_path, " ", _timeout.Token);
                break;
            case "hosted-plaintext":
                options.SmtpUsername = null;
                options.SmtpPasswordFile = null;
                break;
        }
        using var smtp = new SmtpClient();
        Assert.False(await SmtpDelivery.SubmitAsync(options, _mail, smtp, _timeout.Token));
        Assert.False(_listener.Pending());
    }

    [Fact]
    public async Task AbsentStartTlsCapabilityDoesNotFallBackToPlaintextAuthentication()
    {
        var options = CreateSut();
        using var smtp = new SmtpClient();
        var send = SmtpDelivery.SubmitAsync(options, _mail, smtp, _timeout.Token);
        using var client = await _listener.AcceptTcpClientAsync(_timeout.Token);
        using var stream = client.GetStream();
        using var input = new StreamReader(stream);
        using var output = Writer(stream);
        await output.WriteLineAsync("220 localhost ESMTP");
        Assert.StartsWith("EHLO ", await input.ReadLineAsync(_timeout.Token), StringComparison.Ordinal);
        await output.WriteLineAsync("250-localhost\r\n250 AUTH PLAIN");
        Assert.False(await send);
        Assert.Null(await input.ReadLineAsync(_timeout.Token));
    }

    private async Task<MimeMessage> AcceptSmtpAsync(X509Certificate2 certificate, bool implicitTls, CancellationToken ct)
    {
        using var client = await _listener.AcceptTcpClientAsync(ct);
        using var socket = client.GetStream();
        if (!implicitTls)
        {
            using var greeting = Writer(socket);
            using var input = new StreamReader(socket, leaveOpen: true);
            await greeting.WriteLineAsync("220 localhost ESMTP");
            Assert.StartsWith("EHLO ", await input.ReadLineAsync(ct), StringComparison.Ordinal);
            await greeting.WriteLineAsync("250-localhost\r\n250 STARTTLS");
            Assert.Equal("STARTTLS", await input.ReadLineAsync(ct));
            await greeting.WriteLineAsync("220 ready");
        }
        using var secure = new SslStream(socket);
        await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, ct);
        using var reader = new StreamReader(secure, Encoding.UTF8);
        using var writer = Writer(secure);
        if (implicitTls)
        {
            await writer.WriteLineAsync("220 localhost ESMTP");
        }
        Assert.StartsWith("EHLO ", await reader.ReadLineAsync(ct), StringComparison.Ordinal);
        await writer.WriteLineAsync("250-localhost\r\n250 AUTH PLAIN");
        Assert.Equal("AUTH PLAIN " + Convert.ToBase64String(Encoding.ASCII.GetBytes("\0service\0" + Password)),
            await reader.ReadLineAsync(ct));
        await writer.WriteLineAsync("235 authenticated");
        Assert.StartsWith("MAIL FROM:", await reader.ReadLineAsync(ct), StringComparison.Ordinal);
        await writer.WriteLineAsync("250 ok");
        Assert.Equal($"RCPT TO:<{Recipient}>", await reader.ReadLineAsync(ct));
        await writer.WriteLineAsync("250 ok");
        Assert.Equal("DATA", await reader.ReadLineAsync(ct));
        await writer.WriteLineAsync("354 continue");
        var text = new StringBuilder();
        while (await reader.ReadLineAsync(ct) is { } line && line != ".")
        {
            text.AppendLine(line);
        }
        await writer.WriteLineAsync("250 queued");
        using var data = new MemoryStream(Encoding.UTF8.GetBytes(text.ToString()));
        return await MimeMessage.LoadAsync(data, ct);
    }

    private static StreamWriter Writer(Stream stream) =>
        new(stream, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true, NewLine = "\r\n" };

    public void Dispose()
    {
        _listener.Dispose();
        _timeout.Dispose();
        File.Delete(_path);
    }
}
