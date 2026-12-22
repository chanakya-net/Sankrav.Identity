using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Publisher;

namespace Sankrav.Identity.Integration.Tests;

public sealed class PublisherProxyTests : IDisposable
{
    private const string Proxy = "100.100.0.5";
    // The certificate is accepted before the empty request itself is judged.
    private const HttpStatusCode Recognised = HttpStatusCode.BadRequest;
    private readonly X509Certificate2 _directory = Create("CN=directory", DateTimeOffset.UtcNow.AddMinutes(10));
    private readonly X509Certificate2 _stranger = Create("CN=stranger", DateTimeOffset.UtcNow.AddMinutes(10));

    [Theory]
    [InlineData(Proxy, "https", Recognised)]
    [InlineData("::ffff:" + Proxy, "https", Recognised)]
    [InlineData(Proxy, "http", HttpStatusCode.Unauthorized)]
    [InlineData("203.0.113.9", "https", HttpStatusCode.Unauthorized)]
    public async Task OnlyATrustedProxyCanPassOnACertificate(string sender, string scheme, HttpStatusCode expected) =>
        Assert.Equal(expected, await SendAsync(sender, scheme, Describe(_directory)));

    [Fact]
    public async Task CertificateAddedByAVisitor_IsNeverAccepted()
    {
        var forged = Describe(_directory);
        var real = Describe(_stranger);

        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https", real));
        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https", forged + "," + real));
        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https", forged + ";" + real));
        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https", forged, real));
    }

    [Fact]
    public async Task UnusableCertificate_IsRefused()
    {
        using var expired = Create("CN=directory", DateTimeOffset.UtcNow.AddMinutes(-1));
        var wrongHash = Describe(_directory).Replace("Hash=", "Hash=0", StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https"));
        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https", "Hash=00;Cert=\"nonsense\""));
        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https", wrongHash));
        Assert.Equal(HttpStatusCode.Unauthorized, await SendAsync(Proxy, "https", [Describe(expired)], expired));
    }

    public void Dispose()
    {
        _directory.Dispose();
        _stranger.Dispose();
    }

    private Task<HttpStatusCode> SendAsync(string sender, string scheme, params string[] certificates) =>
        SendAsync(sender, scheme, certificates, _directory);

    private static async Task<HttpStatusCode> SendAsync(string sender, string scheme, string[] certificates, X509Certificate2 directory)
    {
        await using var publisher = CreateSut(sender, directory);
        using var client = publisher.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Put, "/directory");
        request.Headers.Add("X-Forwarded-For", "198.51.100.1");
        request.Headers.Add("X-Forwarded-Proto", scheme);
        request.Headers.Add(ForwardedCertificates.Header, certificates);
        request.Content = JsonContent.Create(new { environment = "another" });
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    // The layout that Azure Container Apps sends.
    private static string Describe(X509Certificate2 certificate) =>
        $"Hash={certificate.GetCertHashString(HashAlgorithmName.SHA256)};"
        + $"Cert=\"{Uri.EscapeDataString(certificate.ExportCertificatePem())}\"";

    private static X509Certificate2 Create(string name, DateTimeOffset expires)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(expires.AddHours(-1), expires);
    }

    private static PublisherBehindProxy CreateSut(string sender, X509Certificate2 directory) =>
        new(IPAddress.Parse(sender), directory.GetCertHashString(HashAlgorithmName.SHA256));

    private sealed class PublisherBehindProxy(IPAddress sender, string directory) : WebApplicationFactory<PublishingService>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseSetting("ConnectionStrings:Publisher", "Host=unused.invalid");
            builder.UseSetting("Publishing:Environment", "local");
            builder.UseSetting("Publishing:DirectoryCertificate", directory);
            builder.UseSetting("IdentityPlatform:TrustedProxyCidrs:0", "100.100.0.0/17");
            builder.ConfigureServices(services => services.AddSingleton<IStartupFilter>(new Sender(sender)));
        }
    }

    private sealed class Sender(IPAddress address) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((HttpContext context, RequestDelegate following) =>
            {
                context.Connection.RemoteIpAddress = address;
                return following(context);
            });
            next(app);
        };
    }
}
