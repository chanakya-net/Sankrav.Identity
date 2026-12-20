using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.TestHost;
using NSubstitute;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.AspNetCore.Unit.Tests;

public sealed class DeliveryFramingTests
{
    private const string Events = "/internal/identity/events";
    private const string LogoutPath = "/internal/identity/backchannel-logout";

    [Fact]
    public async Task UnframedAndTruncatedRequestsAreBoundedAndNeverAcknowledgeInvalidInput()
    {
        var harness = new AdapterTests();
        await using var app = await harness.CreateSutAsync();
        using var browser = app.GetTestClient();
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", new string('x', 43));
        harness.Validator.ValidateEventsAsync("compact", Arg.Any<CancellationToken>())
            .Returns(Task.FromException<Delivery>(new IdentityClientException("unknown_key")));
        using var body = new StreamContent(new MemoryStream("compact"u8.ToArray()));
        body.Headers.ContentType = new MediaTypeHeaderValue("application/sankrav-events+jwt");
        using var request = new HttpRequestMessage(HttpMethod.Post, Events) { Content = body };
        request.Headers.TransferEncodingChunked = true;
        var retry = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, retry.StatusCode);
        Assert.NotNull(retry.Headers.RetryAfter);
        using var invalid = new StringContent("invalid token", Encoding.UTF8, "application/sankrav-events+jwt");
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsync(Events, invalid)).StatusCode);
        using var huge = new StringContent(new string('x', 16400), Encoding.UTF8, "application/x-www-form-urlencoded");
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.PostAsync(LogoutPath, huge)).StatusCode);
        await harness.Inbox.DidNotReceiveWithAnyArgs().CommitAsync(null!, default);
    }
}
