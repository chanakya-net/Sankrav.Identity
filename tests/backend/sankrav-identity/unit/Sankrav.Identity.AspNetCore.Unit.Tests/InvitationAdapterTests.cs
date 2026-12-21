using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;
using static Sankrav.Identity.AspNetCore.Unit.Tests.AdapterTests;

namespace Sankrav.Identity.AspNetCore.Unit.Tests;

public sealed class InvitationAdapterTests
{
    private readonly AdapterTests _fixture = new();

    [Fact]
    public async Task InvitationIsProtectedThroughSignInAndOnlyCompletesInTheOriginatingTab()
    {
        await using var app = await _fixture.CreateSutAsync();
        using var client = app.GetTestClient();
        await _fixture.BeginAsync(client);
        var completion = app.Services.GetRequiredService<IIdentityInvitationCompletion>();
        var handoff = ArrangeHandoff(completion);
        var body = new StartInvitation(Digest, handoff.Encode());
        Assert.Equal(HttpStatusCode.BadRequest, (await StartAsync(client, "/join")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(Root + "invitation", body)).StatusCode);
        client.DefaultRequestHeaders.Add("Origin", Origin);
        var invalid = body with { Handoff = "bad" };
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(Root + "invitation", invalid)).StatusCode);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        _fixture.Protocol.RedeemAsync(Arg.Any<CodeRedemption>(), Arg.Any<CancellationToken>())
            .Returns(new IdentityResult(AdapterTests.Issuer, "sim-web", "subject", "session", now, now + 300, "nonce", now,
                ["mfa", "totp"], 1));
        var state = await BeginInvitationAsync(client, body);
        var callback = await client.GetAsync(Root + "callback?state=" + state + "&code=ok&iss=" + AdapterTests.Issuer);
        Assert.Equal("/sign-in?complete=1", callback.Headers.Location!.OriginalString);
        _fixture.Track(client, callback);
        Assert.Equal(HttpStatusCode.Unauthorized, (await FinishAsync(client, Secret)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await FinishAsync(client, Tab)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await FinishAsync(client, Tab)).StatusCode);
        await completion.Received(1).CompleteInvitationAsync(
            Arg.Any<HttpContext>(), Arg.Is<IdentityResult>(x => x.Email == null && x.Name == null), handoff, Arg.Any<CancellationToken>());
        await _fixture.Completion.DidNotReceiveWithAnyArgs().CompleteAsync(null!, null!, null!, default);
    }

    private static InvitationHandoff ArrangeHandoff(IIdentityInvitationCompletion completion)
    {
        completion.CompleteInvitationAsync(
            Arg.Any<HttpContext>(), Arg.Any<IdentityResult>(), Arg.Any<InvitationHandoff>(), Arg.Any<CancellationToken>())
            .Returns(Results.Ok());
        var offer = new InvitationReference(Guid.NewGuid(), 1, "local:Simulated:");
        return new InvitationHandoff(new InvitationLookup(offer, Guid.NewGuid()), Secret);
    }

    private async Task<string> BeginInvitationAsync(HttpClient client, StartInvitation body)
    {
        var start = await client.PostAsJsonAsync(Root + "invitation", body);
        start.EnsureSuccessStatusCode();
        _fixture.Track(client, start);
        var json = await start.Content.ReadFromJsonAsync<JsonElement>();
        var location = json.GetProperty("navigationUrl").GetString()!;
        Assert.DoesNotContain(Secret, location, StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, _fixture.Sealed, StringComparison.Ordinal);
        Assert.DoesNotContain(body.Handoff, location, StringComparison.Ordinal);
        await _fixture.Protocol.Received().CreateAuthorizationAsync(
            Arg.Is<AuthorizationRequest>(r => !r.ForceFresh && r.RequireMfa), Arg.Any<CancellationToken>());
        return QueryHelpers.ParseQuery(new Uri(location).Query)["state"].ToString();
    }
}

internal static class AdapterTestServices
{
    internal static void Register(IServiceCollection services)
    {
        var credentials = Substitute.For<IIdentityCredentialSource>();
        credentials.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(Secret);
        services.AddSingleton(credentials);
        services.AddSingleton(Substitute.For<IIdentityInvitationCompletion>());
    }
}
