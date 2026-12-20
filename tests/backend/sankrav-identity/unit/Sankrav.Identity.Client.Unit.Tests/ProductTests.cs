using System.Net;
using System.Text.Json;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class ProductTests
{
    private static SdkFixture CreateSut() => new();
    private static readonly Binding Binding = new("subject", "sid");

    private static HttpResponseMessage Status(object value, long? evaluated)
    {
        var response = SdkFixture.Json(value);
        if (evaluated.HasValue)
        {
            response.Headers.Add("X-Identity-Evaluated-At", evaluated.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return response;
    }

    [Fact]
    public async Task StatusPreservesOrderAndAuthoritativeTimeAndUsesStatusCredential()
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v1/status"] = () => Status(new StatusResponse(
            [new(true, 2, sut.Now + 90, 1), new(false)]), sut.Now);
        var result = await sut.Products.CheckAsync(new StatusRequest([Binding, new("other", "other-sid")]), default);
        Assert.Equal(sut.Clock.GetUtcNow(), result.EvaluatedAtUtc);
        Assert.True(result.Items[0].Active);
        Assert.False(result.Items[1].Active);
        Assert.Equal("credential-identity--status-query--" + SdkFixture.Product, Assert.Single(sut.Handler.Requests).Bearer);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(-300)]
    [InlineData(61)]
    public async Task UntrustedOrStaleEvaluationTimeFailsClosed(int? offset)
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v1/status"] = () => Status(new { items = new[] { new { active = false } } }, sut.Now + offset);
        var failure = await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Products.CheckAsync(new StatusRequest([Binding]), default));
        Assert.Equal("invalid_response", failure.Code);
    }

    [Theory]
    [InlineData("""{"items":[]}""")]
    [InlineData("""{"items":[{"active":false,"revision":2}]}""")]
    [InlineData("""{"items":[{"active":true,"revision":1}]}""")]
    [InlineData("""{"items":[{"active":false,"active":true}]}""")]
    [InlineData("""{"items":[null]}""")]
    public async Task MalformedStatusCannotGrantAccess(string json)
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v1/status"] = () =>
        {
            var response = SdkFixture.Raw(json);
            response.Headers.Add("X-Identity-Evaluated-At", sut.Now.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return response;
        };
        var failure = await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Products.CheckAsync(new StatusRequest([Binding]), default));
        Assert.Equal("invalid_response", failure.Code);
    }

    [Fact]
    public async Task StatusAndSignalAndSnapshotRejectInvalidInputPriorToNetwork()
    {
        using var sut = CreateSut();
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.CheckAsync(new StatusRequest([]), default));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Products.CheckAsync(new StatusRequest(Enumerable.Repeat(Binding, 201).ToArray()), default));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Products.CheckAsync(new StatusRequest([new Binding("", "sid")]), default));
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.TerminateAsync(new Binding("subject", ""), default));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Products.SignalAsync(new Signal("id", "subject", "Unknown"), default));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Products.SignalAsync(new Signal("id", "subject", "ReviewStatus"), default));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Products.ReadSnapshotAsync(new SnapshotRequest(0, 501), default));
        Assert.Empty(sut.Handler.Requests);
    }

    [Fact]
    public async Task SignalAndTerminateRequireExactCommittedReceiptAndDistinctPurpose()
    {
        using var sut = CreateSut();
        var signal = new Signal("signal-id", "subject", "LinkEstablished");
        sut.Handler.Responses["/api/v1/signals"] = () => SdkFixture.Json(new Receipt(signal.Id, true));
        sut.Handler.Responses["/api/v1/sessions/terminate"] = () => SdkFixture.Json(new Receipt(Binding.Sid, true));
        Assert.True((await sut.Products.SignalAsync(signal, default)).Committed);
        Assert.True((await sut.Products.TerminateAsync(Binding, default)).Committed);
        Assert.Equal("credential-identity--product-signal--" + SdkFixture.Product, sut.Handler.Requests[0].Bearer);
        Assert.Equal("credential-identity--status-query--" + SdkFixture.Product, sut.Handler.Requests[1].Bearer);
        sut.Handler.Responses["/api/v1/signals"] = () => SdkFixture.Json(new Receipt("other-id", true));
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.SignalAsync(signal, default));
        sut.Handler.Responses["/api/v1/signals"] = () => SdkFixture.Json(new Receipt(signal.Id, false));
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.SignalAsync(signal, default));
        Assert.Equal(4, sut.Handler.Requests.Count);
    }

    [Fact]
    public async Task SnapshotAndApplicationReceiptUseExactEndpointsAndTerminalPage()
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v1/snapshot"] = () => SdkFixture.Raw(
            """{"items":[{"position":2,"sub":"subject","revision":1,"active":true,"contactVersion":0}],"nextKey":2}""");
        var first = await sut.Products.ReadSnapshotAsync(new SnapshotRequest(1, 1), default);
        Assert.Equal(2, first.NextKey);
        Assert.Equal("?after=1&limit=1", Assert.Single(sut.Handler.Requests).Query);
        sut.Handler.Responses["/api/v1/snapshot"] = () => SdkFixture.Raw("""{"items":[]}""");
        var last = await sut.Products.ReadSnapshotAsync(new SnapshotRequest(2, 1), default);
        Assert.Null(last.NextKey);
        var applied = new ApplicationReceipt(Guid.NewGuid(), Guid.NewGuid(), 1, sut.Clock.GetUtcNow(), "applied");
        sut.Handler.Responses["/api/v2/event-applications"] = () => new HttpResponseMessage(HttpStatusCode.NoContent);
        await sut.Products.ApplyReceiptAsync(applied, default);
        var receipt = sut.Handler.Requests[^1];
        Assert.Equal("credential-identity--product-signal--" + SdkFixture.Product, receipt.Bearer);
        using var body = JsonDocument.Parse(receipt.Body!);
        Assert.Equal(applied.EventId, body.RootElement.GetProperty("eventId").GetGuid());
        sut.Handler.Responses["/api/v2/event-applications"] = () => SdkFixture.Json(new { });
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.ApplyReceiptAsync(applied, default));
    }

    [Theory]
    [InlineData("""{"items":[],"nextKey":2}""")]
    [InlineData("""{"items":[{"position":1,"sub":"subject","revision":1,"active":true,"contactVersion":0}]}""")]
    [InlineData("""{"items":[{"position":2,"sub":"subject","revision":1,"active":true,"contactVersion":0}],"nextKey":3}""")]
    public async Task InvalidSnapshotProgressFailsClosed(string body)
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v1/snapshot"] = () => SdkFixture.Raw(body);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.ReadSnapshotAsync(new SnapshotRequest(1, 1), default));
    }

    [Fact]
    public async Task BoundedResponsesAndUntrustedErrorsDoNotExposeRawProviderData()
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v1/status"] = () => SdkFixture.Raw(new string('x', 65_537));
        var error = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.CheckAsync(new StatusRequest([Binding]), default));
        Assert.Equal("over_limit", error.Code);
        sut.Handler.Responses["/api/v1/status"] = () => SdkFixture.Raw("""{"code":"private-secret"}""", HttpStatusCode.Unauthorized);
        error = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.CheckAsync(new StatusRequest([Binding]), default));
        Assert.Equal("local_access_denied", error.Code);
        Assert.DoesNotContain("private-secret", error.ToString());
    }
}
