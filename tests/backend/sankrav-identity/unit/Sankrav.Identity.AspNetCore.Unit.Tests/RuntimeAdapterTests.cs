using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Sankrav.Identity.Client;

namespace Sankrav.Identity.AspNetCore.Unit.Tests;

public sealed class RuntimeAdapterTests
{
    private const string Public = "https://product.synthetic.test";
    private const string Receiver = "https://receiver.synthetic.test";
    private const string Issuer = "https://issuer.synthetic.test";
    private const string Publisher = "https://publisher.synthetic.test:8443";
    private const string Workload = "test-server";
    private static readonly IdentityBindingTrust Trust = new(Issuer, Publisher, Workload, [Public], Receiver)
    {
        AllowEventConfirmation = true
    };
    private readonly Guid _candidate = Guid.NewGuid();
    private readonly Dictionary<string, string> _secrets = new()
    {
        ["identity--code-redemption--demo-web"] = new string('c', 44),
        ["identity--event-delivery--demo"] = new string('d', 44),
        ["identity--product-signal--demo"] = new string('s', 44),
        ["identity--status-query--demo"] = new string('q', 44),
    };

    private object Binding(long generation, string issuer = Issuer, string workload = Workload, string? callback = null) => new
    {
        candidateId = _candidate,
        workload,
        generation,
        active = generation > 0,
        issuer,
        product = "demo",
        clientId = "demo-web",
        redirectUri = callback ?? Public + Trust.CallbackPath,
        logoutUri = Public + Trust.LogoutReturnPath,
        eventEndpoint = Receiver + Trust.EventPath,
        backchannelLogoutUri = Receiver + Trust.BackchannelPath,
        scopes = new[] { "openid" },
        invitations = false,
        eventConfirmation = true,
        versions = _secrets.ToDictionary(p => p.Key, p => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(p.Value))))
    };

    [Fact]
    public async Task UnboundAndPendingStayClosedThenActivateWithoutRestart()
    {
        using var handler = new BindingEndpoint(_secrets);
        using var certificate = Certificate();
        await using var app = await CreateSutAsync(handler, certificate);
        using var browser = app.GetTestClient();
        var runtime = app.Services.GetRequiredService<IdentityRuntime>();
        var callback = Public + Trust.CallbackPath;
        await runtime.RefreshAsync(default);
        Assert.Empty(runtime.Active);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await browser.GetAsync(callback)).StatusCode);
        using var head = new HttpRequestMessage(HttpMethod.Head, callback);
        Assert.Equal(HttpStatusCode.NoContent, (await browser.SendAsync(head)).StatusCode);
        handler.Profile = Binding(0);
        await runtime.RefreshAsync(default);
        Assert.Empty(runtime.Active);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await browser.GetAsync(callback)).StatusCode);
        handler.Profile = Binding(3);
        await runtime.RefreshAsync(default);
        var connected = Assert.Single(runtime.Active);
        Assert.Equal(3, connected.Generation);
        Assert.Equal(HttpStatusCode.SeeOther, (await browser.GetAsync(callback)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsync(Public + "/auth/identity/start", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.PostAsync(Receiver + Trust.EventPath, null)).StatusCode);
        await runtime.ReportSmokeAsync(connected, true, default);
        Assert.Contains("\"smoke\":true", handler.LastAck);
        Assert.DoesNotContain(_secrets.Values.First(), handler.LastAck);
    }

    [Fact]
    public async Task RejectsMismatchedOrStaleProfilesAndRetainsLastWorkingGeneration()
    {
        using var handler = new BindingEndpoint(_secrets) { Profile = Binding(4) };
        using var certificate = Certificate();
        await using var app = await CreateSutAsync(handler, certificate);
        var runtime = app.Services.GetRequiredService<IdentityRuntime>();
        await runtime.RefreshAsync(default);
        foreach (var invalid in new[]
        {
            Binding(3), Binding(5, issuer: Public), Binding(5, workload: "foreign"), Binding(5, callback: Public + "/changed")
        })
        {
            handler.Profile = invalid;
            await Assert.ThrowsAsync<IdentityClientException>(() => runtime.RefreshAsync(default));
            Assert.Equal(4, Assert.Single(runtime.Active).Generation);
        }
        handler.Profile = Binding(5);
        handler.Corrupt = true;
        await Assert.ThrowsAsync<IdentityClientException>(() => runtime.RefreshAsync(default));
        Assert.Equal(4, Assert.Single(runtime.Active).Generation);
    }

    private static X509Certificate2 Certificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=workload", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
    }

    private static async Task<WebApplication> CreateSutAsync(BindingEndpoint handler, X509Certificate2 certificate)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton(Substitute.For<IIdentityAttemptStore>());
        builder.Services.AddSingleton(Substitute.For<IIdentityInbox>());
        builder.Services.AddSingleton(Substitute.For<IIdentityCompletion>());
        builder.Services.AddRuntimeSankravIdentity(Trust, certificate, new(["/"], "/", "/"));
        builder.Services.AddHttpClient("SankravBinding").ConfigurePrimaryHttpMessageHandler(() => handler);
        var app = builder.Build();
        app.MapRuntimeSankravIdentity();
        await app.StartAsync();
        return app;
    }

    private sealed class BindingEndpoint(Dictionary<string, string> secrets) : HttpMessageHandler
    {
        public object? Profile { get; set; }
        public bool Corrupt { get; set; }
        public string? LastAck { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Assert.Equal(Publisher, uri.GetLeftPart(UriPartial.Authority));
            if (uri.AbsolutePath == "/binding")
            {
                return Profile == null ? new(HttpStatusCode.NoContent)
                    : new(HttpStatusCode.OK) { Content = JsonContent.Create(new[] { Profile }) };
            }
            if (uri.Segments[^1] == "ack")
            {
                LastAck = await request.Content!.ReadAsStringAsync(cancellationToken);
                return new(HttpStatusCode.NoContent);
            }
            return new(HttpStatusCode.OK) { Content = new StringContent(Corrupt ? "bad" : secrets[uri.Segments[^1]]) };
        }
    }
}
