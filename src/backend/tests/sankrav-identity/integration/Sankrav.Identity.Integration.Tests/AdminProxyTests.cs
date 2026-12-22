using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Admin;

namespace Sankrav.Identity.Integration.Tests;

public sealed class AdminProxyTests
{
    private const string Proxy = "100.100.0.5";

    [Theory]
    [InlineData(Proxy, "https", HttpStatusCode.OK)]
    [InlineData(Proxy, "http", HttpStatusCode.BadRequest)]
    [InlineData("203.0.113.9", "https", HttpStatusCode.BadRequest)]
    public async Task OnlyATrustedProxyCanVouchForHttps(string sender, string scheme, HttpStatusCode expected)
    {
        await using var admin = CreateSut(sender);
        using var client = admin.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/admin/v1/session/start");
        request.Headers.Add("X-Forwarded-For", "198.51.100.1");
        request.Headers.Add("X-Forwarded-Proto", scheme);

        using var response = await client.SendAsync(request);

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task LoginLimit_CountsEachVisitorSeparately()
    {
        await using var admin = CreateSut(Proxy);
        using var client = admin.CreateClient();
        for (var attempt = 0; attempt < 10; attempt++)
        {
            Assert.Equal(HttpStatusCode.Forbidden, await LoginAsync(client, "198.51.100.1"));
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, await LoginAsync(client, "198.51.100.1"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await LoginAsync(client, "192.0.2.77, 198.51.100.1"));
        Assert.Equal(HttpStatusCode.Forbidden, await LoginAsync(client, "198.51.100.2"));
    }

    // Without the anti-forgery value a login is refused before it reaches the database, but it still counts towards the limit.
    private static async Task<HttpStatusCode> LoginAsync(HttpClient client, string forwardedFor)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/admin/v1/session/login");
        request.Headers.Add("X-Forwarded-For", forwardedFor);
        request.Headers.Add("X-Forwarded-Proto", "https");
        request.Content = JsonContent.Create(new { name = "operator", password = "not-a-real-password", code = "000000" });
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    private static AdminBehindProxy CreateSut(string sender) => new(IPAddress.Parse(sender));

    private sealed class AdminBehindProxy(IPAddress sender) : WebApplicationFactory<AdminProgram>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseSetting("ConnectionStrings:IdentityDb", "Host=unused.invalid");
            builder.UseSetting("ConnectionStrings:OperatorAuthenticationDb", "Host=unused.invalid");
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
