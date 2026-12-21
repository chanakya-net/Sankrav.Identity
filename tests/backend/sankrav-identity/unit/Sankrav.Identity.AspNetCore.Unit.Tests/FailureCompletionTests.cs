using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using NSubstitute;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;
using static Sankrav.Identity.AspNetCore.Unit.Tests.AdapterTests;

namespace Sankrav.Identity.AspNetCore.Unit.Tests;

public sealed class FailureCompletionTests
{
    [Theory]
    [InlineData("error=contact_required", "contact_required")]
    [InlineData("error=unmet_authentication_requirements", "mfa_enrollment")]
    [InlineData("error=temporarily_unavailable", "unavailable")]
    [InlineData("error=custom&error_description=secret", "identity")]
    [InlineData("code=secret", "unavailable")]
    public async Task OptionalFailureCompletionRequiresOriginalTabAndNeverReplays(string response, string expected)
    {
        var sut = new AdapterTests();
        var failure = Substitute.For<IIdentityFailureCompletion>();
        failure.CompleteFailureAsync(Arg.Any<HttpContext>(), "/home", expected, Arg.Any<CancellationToken>()).Returns(Results.Ok());
        await using var app = await sut.CreateSutAsync(true, failure);
        using var browser = app.GetTestClient();
        var state = await sut.BeginAsync(browser);
        sut.Protocol.RedeemAsync(Arg.Any<CodeRedemption>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException<IdentityResult>(new IdentityClientException("unavailable")));
        var path = Root + "callback?state=" + state + "&" + response + "&iss=" + AdapterTests.Issuer;
        using var callback = await browser.GetAsync(path);
        Assert.Equal("/sign-in?complete=1", callback.Headers.Location!.OriginalString);
        sut.Track(browser, callback);
        Assert.Equal(HttpStatusCode.Unauthorized, (await FinishAsync(browser, Secret)).StatusCode);
        await failure.DidNotReceiveWithAnyArgs().CompleteFailureAsync(null!, null!, null!, default);
        Assert.Equal(HttpStatusCode.OK, (await FinishAsync(browser, Tab)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await FinishAsync(browser, Tab)).StatusCode);
        await failure.Received(1).CompleteFailureAsync(Arg.Any<HttpContext>(), "/home", expected, Arg.Any<CancellationToken>());
        await sut.Completion.DidNotReceiveWithAnyArgs().CompleteAsync(null!, null!, null!, default);
    }
}
