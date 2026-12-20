using System.Net;
using System.Text;
using System.Net.Http.Headers;
using Sankrav.Identity.Contracts;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;

namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class TransportFailureTests
{
    private static SdkFixture CreateSut() => new();

    [Fact]
    public async Task EmptyOrMalformedProofNeverCallsProvider()
    {
        using var sut = CreateSut();
        var request = new AuthorizationRequest("state", "nonce", "short");
        Assert.Equal(nameof(AuthorizationRequest), request.ToString());
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.CreateAuthorizationAsync(request, default));
        var redemption = new CodeRedemption("", "nonce", SdkFixture.Verifier);
        Assert.Equal(nameof(CodeRedemption), redemption.ToString());
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.RedeemAsync(redemption, default));
        Assert.Empty(sut.Handler.Requests);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"id_token":""}""")]
    [InlineData("""{"id_token":"value","refresh_token":"secret"}""")]
    [InlineData("not json")]
    public async Task MalformedTokenResponseIsRejectedWithoutEchoingSensitiveContent(string body)
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/connect/token"] = () => SdkFixture.Raw(body);
        var error = await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default));
        Assert.Equal("invalid_response", error.Code);
        Assert.DoesNotContain(body, error.Message);
    }

    [Fact]
    public async Task TransportTimeoutMalformedJsonAndWrongMediaTypeFailClosed()
    {
        using var sut = CreateSut();
        var request = new AuthorizationRequest("state", "nonce", SdkFixture.Verifier);
        sut.Handler.Responses["/.well-known/openid-configuration"] = () => throw new OperationCanceledException();
        var timeout = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.CreateAuthorizationAsync(request, default));
        Assert.Equal("unavailable", timeout.Code);
        sut.Clock.Advance(TimeSpan.FromSeconds(6));
        sut.Handler.Responses["/.well-known/openid-configuration"] = () => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("text", Encoding.UTF8, "text/html"),
        };
        var media = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.CreateAuthorizationAsync(request, default));
        Assert.Equal("invalid_response", media.Code);
        sut.Clock.Advance(TimeSpan.FromSeconds(6));
        sut.Handler.Responses["/.well-known/openid-configuration"] = () => SdkFixture.Raw("{");
        var malformed = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.CreateAuthorizationAsync(request, default));
        Assert.Equal("invalid_metadata", malformed.Code);
        sut.Clock.Advance(TimeSpan.FromSeconds(6));
        sut.Handler.Responses["/.well-known/openid-configuration"] = () => throw new HttpRequestException("private upstream error");
        var failed = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.CreateAuthorizationAsync(request, default));
        Assert.Equal("unavailable", failed.Code);
        Assert.DoesNotContain("private upstream error", failed.ToString());
    }

    [Theory]
    [InlineData("""{"keys":[]}""")]
    [InlineData("""{"keys":[{"kty":"oct","alg":"HS256","kid":"oidc","use":"sig","k":"YWJj"}]}""")]
    [InlineData("""{"keys":[{"kid":"oidc","kty":"RSA","alg":"RS256","use":"sig","n":"bad!","e":"AQAB"}]}""")]
    [InlineData("{")]
    public async Task InvalidKeySetCannotValidateToken(string body)
    {
        using var sut = CreateSut();
        sut.ReturnToken(sut.Sign(sut.Identity()));
        sut.Handler.Responses["/.well-known/jwks"] = () => SdkFixture.Raw(body);
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default));
    }

    [Fact]
    public async Task MissingCredentialFailsBeforeTokenExchange()
    {
        using var sut = new SdkFixture(new EmptyCredentialSource());
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default));
        Assert.Single(sut.Handler.Requests);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task DiscoveryUsesProviderMaxAgeWithoutAvailabilityGap(int ttlSeconds)
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/.well-known/openid-configuration"] = () =>
        {
            var response = SdkFixture.Json(SdkFixture.Discovery());
            response.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromSeconds(ttlSeconds) };
            return response;
        };
        var request = new AuthorizationRequest("state", "nonce", SdkFixture.Verifier);
        await sut.Protocol.CreateAuthorizationAsync(request, default);
        sut.Clock.Advance(TimeSpan.FromSeconds(ttlSeconds));
        await sut.Protocol.CreateAuthorizationAsync(request, default);
        Assert.Equal(2, sut.Handler.Requests.Count(r => r.Path == "/.well-known/openid-configuration"));
    }

    [Theory]
    [InlineData(HttpStatusCode.BadGateway)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.GatewayTimeout)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    public async Task LargeGatewayPagesRemainRetryableAndPreserveHttpStatus(HttpStatusCode status)
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v2/event-applications"] = () => new HttpResponseMessage(status)
        {
            Content = new StringContent(new string('x', 10_000), Encoding.UTF8, "text/html"),
        };
        var receipt = new ApplicationReceipt(Guid.NewGuid(), Guid.NewGuid(), 1, sut.Clock.GetUtcNow(), "applied");
        var error = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.ApplyReceiptAsync(receipt, default));
        Assert.Equal("unavailable", error.Code);
        Assert.Equal((int)status, error.StatusCode);
        Assert.Single(sut.Handler.Requests);
    }

    [Fact]
    public async Task LargeNonRetryableErrorBodyDoesNotMaskHttpStatus()
    {
        using var sut = CreateSut();
        sut.Handler.Responses["/api/v2/event-applications"] = () => SdkFixture.Raw(new string('x', 10_000), HttpStatusCode.Forbidden);
        var receipt = new ApplicationReceipt(Guid.NewGuid(), Guid.NewGuid(), 1, sut.Clock.GetUtcNow(), "applied");
        var error = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Products.ApplyReceiptAsync(receipt, default));
        Assert.Equal("local_access_denied", error.Code);
        Assert.Equal(403, error.StatusCode);
    }

    private sealed class EmptyCredentialSource : IIdentityCredentialSource
    {
        public ValueTask<string> GetAsync(string reference, CancellationToken cancellationToken) => ValueTask.FromResult(string.Empty);
    }
}
