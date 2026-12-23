using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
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

    private object Binding(
        long generation, string issuer = Issuer, string workload = Workload, string? callback = null, bool confirmation = true,
        Guid? candidate = null)
    {
        return new
        {
            candidateId = candidate ?? _candidate,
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
            eventConfirmation = confirmation,
            versions = _secrets.ToDictionary(p => p.Key, p => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(p.Value))))
        };
    }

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

    [Fact]
    public async Task RequiredEventConfirmation_RefusesAProposalWithoutItButKeepsAnActiveRegistration()
    {
        using var handler = new BindingEndpoint(_secrets) { Profile = Binding(0, confirmation: false) };
        using var certificate = Certificate();
        using var optional = CreateRuntime(handler, certificate, new Clock());
        await optional.RefreshAsync(default);
        Assert.Equal([_candidate], handler.Acknowledged);

        handler.Acknowledged.Clear();
        using var required = CreateRuntime(handler, certificate, new Clock(), Trust with { RequireEventConfirmation = true });
        await required.RefreshAsync(default);
        Assert.Empty(handler.Acknowledged);

        handler.Profile = Binding(0);
        await required.RefreshAsync(default);
        Assert.Equal([_candidate], handler.Acknowledged);
        handler.Profile = Binding(3, confirmation: false);
        await required.RefreshAsync(default);
        Assert.False(Assert.Single(required.Active).EventConfirmation);
    }

    [Fact]
    public async Task RequiredEventConfirmation_RefusedProposalDoesNotStopOtherRegistrationsAfterARestart()
    {
        var clock = new Clock();
        var valid = Guid.NewGuid();
        using var handler = new BindingEndpoint(_secrets)
        {
            Profile = Binding(0, confirmation: false, candidate: Guid.NewGuid()),
            Others = [Binding(0, candidate: valid), Binding(3)]
        };
        using var certificate = Certificate();
        using var runtime = CreateRuntime(handler, certificate, clock, Trust with { RequireEventConfirmation = true });
        await runtime.RefreshAsync(default);
        Assert.Equal(3, Assert.Single(runtime.Active).Generation);
        Assert.Equal([valid, _candidate], handler.Acknowledged);

        // Repeated receipts for unchanged settings must leave the refused proposal out as well.
        handler.Acknowledged.Clear();
        clock.Now += TimeSpan.FromSeconds(10);
        await runtime.RefreshAsync(default);
        Assert.Equal([valid, _candidate], handler.Acknowledged);
    }

    [Fact]
    public void RequiredEventConfirmation_NeedsSupportForIt()
    {
        using var certificate = Certificate();
        var trust = Trust with { AllowEventConfirmation = false, RequireEventConfirmation = true };
        Assert.Throws<ArgumentException>(
            () => new ServiceCollection().AddRuntimeSankravIdentity(trust, certificate, new(["/"], "/", "/")));
    }

    [Fact]
    public async Task AppliedSettings_AreKeptWhileOneRequestWaitsForChanges()
    {
        using var handler = new BindingEndpoint(_secrets) { Profile = Binding(4) };
        using var certificate = Certificate();
        using var runtime = CreateRuntime(handler, certificate, new Clock());
        await runtime.RefreshAsync(default);
        Assert.Null(handler.Wait);
        var reads = handler.SecretReads;
        await runtime.RefreshAsync(default);
        Assert.Equal("wait=200", handler.Wait);
        Assert.Equal(reads, handler.SecretReads);
        Assert.Equal(TimeSpan.FromSeconds(2), runtime.NextDelay);

        handler.Profile = Binding(5);
        await runtime.RefreshAsync(default);
        Assert.Equal(5, Assert.Single(runtime.Active).Generation);
    }

    [Fact]
    public async Task RejectedSettings_AreReadLessAndLessOftenUntilTheyChange()
    {
        var clock = new Clock();
        using var handler = new BindingEndpoint(_secrets) { Profile = Binding(4), Corrupt = true };
        using var certificate = Certificate();
        using var runtime = CreateRuntime(handler, certificate, clock);
        // One day of requests, each as soon as the runtime allows it.
        for (var end = clock.Now.AddDays(1); clock.Now < end; clock.Now += runtime.NextDelay)
        {
            _ = await Record.ExceptionAsync(() => runtime.RefreshAsync(default));
        }

        Assert.InRange(handler.SecretReads, 40, 70);
        handler.Corrupt = false;
        handler.Profile = Binding(5);
        await runtime.RefreshAsync(default);
        Assert.Equal(5, Assert.Single(runtime.Active).Generation);
    }

    [Theory]
    [InlineData(true, new double[] { 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 1800, 1800 })]
    [InlineData(false, new double[] { 2, 4, 8, 16, 32, 60, 60, 60, 60, 60, 60, 60 })]
    public async Task UnreachablePublisher_DoublesThePauseUpToALimit(bool hasSettings, double[] expected)
    {
        using var handler = new BindingEndpoint(_secrets) { Profile = Binding(4) };
        using var certificate = Certificate();
        using var runtime = CreateRuntime(handler, certificate, new Clock());
        if (hasSettings)
        {
            await runtime.RefreshAsync(default);
        }
        handler.Down = true;
        var pauses = new List<double>();
        for (var attempt = 0; attempt < 12; attempt++)
        {
            await Assert.ThrowsAsync<IdentityClientException>(() => runtime.RefreshAsync(default));
            pauses.Add(runtime.NextDelay.TotalSeconds);
        }

        Assert.Equal(expected, pauses);
        handler.Down = false;
        await runtime.RefreshAsync(default);
        Assert.Equal(TimeSpan.FromSeconds(2), runtime.NextDelay);
    }

    // Without the hosted poller, so only the test asks for settings.
    private static IdentityRuntime CreateRuntime(
        BindingEndpoint handler, X509Certificate2 certificate, TimeProvider clock, IdentityBindingTrust? trust = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(clock);
        services.AddRuntimeSankravIdentity(trust ?? Trust, certificate, new(["/"], "/", "/"));
        services.AddHttpClient("SankravBinding").ConfigurePrimaryHttpMessageHandler(() => handler);
        return services.BuildServiceProvider().GetRequiredService<IdentityRuntime>();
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
        public object[] Others { get; init; } = [];
        public List<Guid> Acknowledged { get; } = [];
        public bool Corrupt { get; set; }
        public bool Down { get; set; }
        public int SecretReads { get; private set; }
        public string? Wait { get; private set; }
        public string? LastAck { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Assert.Equal(Publisher, uri.GetLeftPart(UriPartial.Authority));
            if (uri.AbsolutePath == "/binding")
            {
                return Answer(request);
            }
            if (uri.Segments[^1] == "ack")
            {
                Acknowledged.Add(Guid.Parse(uri.Segments[^2].TrimEnd('/')));
                LastAck = await request.Content!.ReadAsStringAsync(cancellationToken);
                return new(HttpStatusCode.NoContent);
            }
            SecretReads++;
            return new(HttpStatusCode.OK) { Content = new StringContent(Corrupt ? "bad" : secrets[uri.Segments[^1]]) };
        }

        private HttpResponseMessage Answer(HttpRequestMessage request)
        {
            Wait = request.Headers.TryGetValues("Prefer", out var preference) ? Assert.Single(preference) : null;
            if (Down)
            {
                return new(HttpStatusCode.ServiceUnavailable);
            }
            if (Profile == null)
            {
                return new(HttpStatusCode.NoContent);
            }
            var tag = $"\"{CredentialTag(JsonSerializer.Serialize(Profile))}\"";
            var response = request.Headers.IfNoneMatch.Any(known => known.Tag == tag)
                ? new HttpResponseMessage(HttpStatusCode.NotModified)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create<object[]>([Profile, .. Others]) };
            response.Headers.ETag = new(tag);
            return response;
        }

        private static string CredentialTag(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
