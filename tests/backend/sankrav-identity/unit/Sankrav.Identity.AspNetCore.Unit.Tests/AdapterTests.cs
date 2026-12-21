using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.AspNetCore.Unit.Tests;

public sealed class AdapterTests
{
    internal const string Origin = "https://messages.sankrav.test:5187";
    internal const string Issuer = "https://accounts.sankrav.test:8443";
    internal const string Root = "/auth/identity/";
    private const string Events = "/internal/identity/events";
    private const string LogoutPath = "/internal/identity/backchannel-logout";
    internal static readonly string Secret = new('x', 43);
    internal static readonly string Tab = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    internal static readonly string Digest = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(Tab)));
    private readonly IIdentityAttemptStore _store = Substitute.For<IIdentityAttemptStore>();
    internal IIdentityProtocolClient Protocol { get; } = Substitute.For<IIdentityProtocolClient>();
    internal IIdentityInbox Inbox { get; } = Substitute.For<IIdentityInbox>();
    internal IIdentityMessageValidator Validator { get; } = Substitute.For<IIdentityMessageValidator>();
    internal IIdentityCompletion Completion { get; } = Substitute.For<IIdentityCompletion>();
    private readonly Dictionary<string, string> _cookies = [];
    private string? _sealed;
    internal string? Sealed => _sealed;

    [Fact]
    public async Task OnlyTabBoundSingleUseEvidenceCanReachTheHostPolicy()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.GetTestClient();
        var state = await BeginAsync(browser);
        var path = Root + "callback?state=" + state + "&code=example&iss=" + Uri.EscapeDataString(Issuer);
        var result = await browser.GetAsync(path);
        Assert.Equal(HttpStatusCode.SeeOther, result.StatusCode);
        Assert.Equal("/sign-in?complete=1", result.Headers.Location!.OriginalString);
        Assert.True(result.Headers.CacheControl!.NoStore);
        Assert.Contains("samesite=strict", result.Headers.GetValues("Set-Cookie").Single(), StringComparison.OrdinalIgnoreCase);
        Track(browser, result);
        Assert.Equal(HttpStatusCode.OK, (await FinishAsync(browser, Tab)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await FinishAsync(browser, Tab)).StatusCode);
        await Completion.Received(1).CompleteAsync(Arg.Any<HttpContext>(), Arg.Is<IdentityResult>(x => x.Email == null),
            "/home", Arg.Any<CancellationToken>());
        await browser.PostAsync("/cancel", null);
        await _store.Received().CancelAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RequestedProfileAndVerifiedEmailReachCompletionOnlyThroughProtectedEvidence()
    {
        await using var app = await CreateSutAsync(profile: true);
        using var browser = app.GetTestClient();
        var state = await BeginAsync(browser);
        var path = Root + "callback?state=" + state + "&code=example&iss=" + Uri.EscapeDataString(Issuer);
        var result = await browser.GetAsync(path);
        Assert.Equal("/sign-in?complete=1", result.Headers.Location!.OriginalString);
        Assert.DoesNotContain("person@example.test", Sealed);
        Track(browser, result);
        Assert.Equal(HttpStatusCode.OK, (await FinishAsync(browser, Tab)).StatusCode);
        await Completion.Received(1).CompleteAsync(Arg.Any<HttpContext>(), Arg.Is<IdentityResult>(x =>
            x.Email == "person@example.test" && x.EmailVerified == true && x.Name == "Test Person" && x.PhoneNumber == null),
            "/home", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RejectsWrongTabOriginUnsolicitedCallbacksAndUnapprovedReturns()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.GetTestClient();
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync("https://wrong.test/auth/identity/callback")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsync(Origin + Root + "start", null)).StatusCode);
        var state = await BeginAsync(browser);
        Assert.Equal(HttpStatusCode.BadRequest, (await StartAsync(browser, "//evil.test")).StatusCode);
        foreach (var suffix in new[] { "&code=a&code=b", "&iss=https://wrong.test", "&extra=value" })
        {
            var bad = await browser.GetAsync(Root + "callback?state=" + state + suffix);
            Assert.Equal("/sign-in?error=identity", bad.Headers.Location!.OriginalString);
        }
        var unsolicited = await browser.GetAsync(Root + "callback?state=" + Secret + "&code=bad&iss=" + Issuer);
        Assert.Equal("/sign-in?error=identity", unsolicited.Headers.Location!.OriginalString);
        await _store.DidNotReceiveWithAnyArgs().ClaimAsync(null!, default, default);
        var valid = await browser.GetAsync(Root + "callback?state=" + state + "&code=ok&iss=" + Issuer);
        Assert.Equal("/sign-in?complete=1", valid.Headers.Location!.OriginalString);
        Track(browser, valid);
        Assert.Equal(HttpStatusCode.Unauthorized, (await FinishAsync(browser, Secret)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await FinishAsync(browser, "bad")).StatusCode);
        await Completion.DidNotReceiveWithAnyArgs().CompleteAsync(null!, null!, null!, default);
    }

    [Fact]
    public async Task RedirectsToCleanErrorWithoutRetryOrLeakingTheCallback()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.GetTestClient();
        var state = await BeginAsync(browser);
        var enrolled = await browser.GetAsync(
            Root + "callback?state=" + state + "&error=unmet_authentication_requirements&iss=" + Issuer);
        Assert.Equal("/sign-in?error=mfa_enrollment", enrolled.Headers.Location!.OriginalString);
        state = await BeginAsync(browser);
        Protocol.RedeemAsync(Arg.Any<CodeRedemption>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException<IdentityResult>(new IdentityClientException("invalid_token")));
        var path = Root + "callback?state=" + state + "&code=spent&iss=" + Issuer;
        Assert.Equal("/sign-in?error=identity", (await browser.GetAsync(path)).Headers.Location!.OriginalString);
        Assert.Equal("/sign-in?error=identity", (await browser.GetAsync(path)).Headers.Location!.OriginalString);
        await Protocol.Received(1).RedeemAsync(Arg.Any<CodeRedemption>(), Arg.Any<CancellationToken>());
        _sealed = "invalid";
        Assert.Equal("/sign-in?error=identity", (await browser.GetAsync(path)).Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task DeliveryAndLogoutRequireSeparateBearerAndCommitBeforeAcknowledging()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.GetTestClient();
        browser.BaseAddress = new Uri(Origin);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.PostAsync(Events, null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.PostAsync(LogoutPath, null)).StatusCode);
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Secret);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsync(Events, null)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsync(LogoutPath, null)).StatusCode);
        using var invalid = new StringContent("wrong=field", Encoding.UTF8, "application/x-www-form-urlencoded");
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsync(LogoutPath, invalid)).StatusCode);
        var item = new LifecycleEvent("event-id", 1, 1, "subject", "SessionRevoked", 1, JsonSerializer.SerializeToElement(new { }));
        Validator.ValidateEventsAsync("signed", Arg.Any<CancellationToken>()).Returns(new Delivery(Issuer, "sim", 1, 2, [item]));
        Validator.ValidateLogoutAsync("jwt", Arg.Any<CancellationToken>()).Returns(new Logout(Issuer, "client", 1, 2, "jti", []));
        Inbox.CommitAsync(Arg.Any<Delivery>(), Arg.Any<CancellationToken>()).Returns(false, true);
        Inbox.LogoutAsync(Arg.Any<Logout>(), Arg.Any<CancellationToken>()).Returns(false, true);
        foreach (var success in new[] { false, true })
        {
            using var content = new StringContent("signed", Encoding.UTF8, "application/sankrav-events+jwt");
            var response = await browser.PostAsync(Events, content);
            Assert.Equal(success ? HttpStatusCode.OK : HttpStatusCode.Conflict, response.StatusCode);
            if (success)
            {
                Assert.Contains("event-id", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            }
            using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = "jwt" });
            var result = await browser.PostAsync(LogoutPath, form);
            Assert.Equal(success ? HttpStatusCode.NoContent : HttpStatusCode.Conflict, result.StatusCode);
        }
    }

    [Fact]
    public async Task MissingIssuerAndInvalidClientConfigurationAreRejected()
    {
        await using var app = await CreateSutAsync();
        Assert.Throws<InvalidOperationException>(() => app.MapSankravIdentityWeb("/wrong"));
        Assert.Throws<ArgumentException>(() => app.MapSankravIdentityReceivers("//invalid"));
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() => services.AddSankravIdentity(app.Configuration,
            new IdentityWebRoutes(["https://bad.test"], "/login", "/login")));
        using var browser = app.GetTestClient();
        var state = await BeginAsync(browser);
        var missing = await browser.GetAsync(Root + "callback?state=" + state + "&code=bad");
        Assert.Equal("/sign-in?error=identity", missing.Headers.Location!.OriginalString);
        await Protocol.DidNotReceiveWithAnyArgs().RedeemAsync(null!, default);
        using var malformed = new StringContent("{", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsync(Root + "start", malformed)).StatusCode);
        Protocol.CreateAuthorizationAsync(Arg.Any<AuthorizationRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException<Uri>(new TimeoutException()));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await StartAsync(browser, "/home")).StatusCode);
    }

    internal async Task<string> BeginAsync(HttpClient client)
    {
        if (client.BaseAddress?.Host != "messages.sankrav.test")
        {
            client.DefaultRequestHeaders.Host = new Uri(Origin).Authority;
        }
        var bootstrap = await client.GetAsync(Origin + "/csrf");
        Track(client, bootstrap);
        client.DefaultRequestHeaders.Remove("X-CSRF");
        client.DefaultRequestHeaders.Add("X-CSRF", await bootstrap.Content.ReadAsStringAsync());
        var started = await StartAsync(client, "/home");
        started.EnsureSuccessStatusCode();
        Track(client, started);
        var data = await started.Content.ReadFromJsonAsync<JsonElement>();
        return QueryHelpers.ParseQuery(new Uri(data.GetProperty("navigationUrl").GetString()!).Query)["state"].ToString();
    }

    internal static Task<HttpResponseMessage> StartAsync(HttpClient client, string page) =>
        client.PostAsJsonAsync(Origin + Root + "start", new StartIdentity(Digest, page, true));

    internal static Task<HttpResponseMessage> FinishAsync(HttpClient client, string tab) =>
        client.PostAsJsonAsync(Origin + Root + "complete", new CompleteIdentity(tab));

    internal void Track(HttpClient client, HttpResponseMessage response)
    {
        if (response.Headers.TryGetValues("Set-Cookie", out var cookies))
        {
            foreach (var cookie in cookies)
            {
                var first = cookie.Split(';')[0].Split('=', 2);
                _cookies[first[0]] = first[1];
            }
        }
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", string.Join("; ", _cookies.Select(kv => kv.Key + "=" + kv.Value)));
    }


    internal async Task<WebApplication> CreateSutAsync(bool profile = false, IIdentityFailureCompletion? failure = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        var section = builder.Configuration.GetSection("Identity");
        section["Issuer"] = Issuer;
        section["PublicOrigin"] = Origin;
        section["ClientId"] = "sim-web";
        section["Product"] = "sim";
        section["CredentialReferences:Redemption"] = "identity--code-redemption--sim-web";
        section["CredentialReferences:Status"] = "identity--status-query--sim";
        section["CredentialReferences:Signals"] = "identity--product-signal--sim";
        section["CredentialReferences:Invitations"] = "identity--product-invitation--sim-web";
        section["CredentialReferences:Delivery"] = "identity--event-delivery--sim";
        if (profile)
        {
            section["Scopes:0"] = "openid";
            section["Scopes:1"] = "profile";
            section["Scopes:2"] = "email";
        }
        if (failure is not null)
        {
            section["RequireVerifiedEmail"] = "true";
            builder.Services.AddSingleton(failure);
        }
        Register(builder.Services, section);
        SetUpProtocol();
        var app = builder.Build();
        app.MapSankravIdentityWeb();
        app.MapSankravIdentityReceivers();
        app.MapGet("/csrf", (HttpContext c, IAntiforgery csrf) => Results.Text(csrf.GetAndStoreTokens(c).RequestToken!));
        app.MapPost("/cancel", (HttpContext c) => c.CancelSankravIdentityAsync());
        await app.StartAsync();
        app.GetTestServer().BaseAddress = new Uri(Origin);
        return app;
    }

    private void Register(IServiceCollection services, Microsoft.Extensions.Configuration.IConfiguration section)
    {
        services.AddSankravIdentity(section, new IdentityWebRoutes(["/home", "/join"], "/sign-in", "/sign-in"));
        AdapterTestServices.Register(services);
        services.AddSingleton(Protocol).AddSingleton(_store);
        services.AddSingleton(Inbox).AddSingleton(Validator).AddSingleton(Completion);
    }

    [Fact]
    public async Task MalformedDeliveryIsSplittableWhileServiceFailureRemainsRetryable()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.GetTestClient();
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Secret);
        foreach (var failure in new[] { "invalid_token", "unknown_key" })
        {
            Validator.ValidateEventsAsync(failure, Arg.Any<CancellationToken>())
                .Returns(Task.FromException<Delivery>(new IdentityClientException(failure)));
            using var content = new StringContent(failure, Encoding.UTF8, "application/sankrav-events+jwt");
            var response = await browser.PostAsync(Events, content);
            Assert.Equal(failure == "invalid_token" ? HttpStatusCode.BadRequest : HttpStatusCode.ServiceUnavailable, response.StatusCode);
        }
        await Inbox.DidNotReceiveWithAnyArgs().CommitAsync(null!, default);
    }

    private void SetUpProtocol()
    {
        _store.CreateAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(call => { _sealed = call.ArgAt<string>(1); return Task.CompletedTask; });
        _store.ClaimAsync(Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(_ => Interlocked.Exchange(ref _sealed, null));
        _store.TakeAsync(Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(_ => Interlocked.Exchange(ref _sealed, null));
        _store.StageAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(call => { _sealed = call.ArgAt<string>(1); return true; });
        Protocol.CreateAuthorizationAsync(Arg.Any<AuthorizationRequest>(), Arg.Any<CancellationToken>())
            .Returns(call => new Uri(Issuer + "/connect/authorize?state=" + call.Arg<AuthorizationRequest>().State));
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Protocol.RedeemAsync(Arg.Any<CodeRedemption>(), Arg.Any<CancellationToken>())
            .Returns(new IdentityResult(Issuer, "sim-web", "subject", "session", now, now + 300, "nonce", now, ["mfa"], 1,
                "person@example.test", true, "masked", true, "Test Person"));
        Completion.CompleteAsync(Arg.Any<HttpContext>(), Arg.Any<IdentityResult>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Results.Ok());
    }
}
