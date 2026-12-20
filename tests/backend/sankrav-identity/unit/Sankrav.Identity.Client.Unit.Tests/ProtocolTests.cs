using System.Net;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class ProtocolTests
{
    private static SdkFixture CreateSut() => new();

    [Fact]
    public async Task PinnedDiscoveryRequestsPkceAndForcedFreshAuthenticationThenRedeemsOnce()
    {
        using var sut = CreateSut();
        var url = await sut.Protocol.CreateAuthorizationAsync(
            new AuthorizationRequest("state", "nonce", SdkFixture.Verifier, true), default);
        Assert.Equal(SdkFixture.Issuer + "/connect/authorize", url.GetLeftPart(UriPartial.Path));
        Assert.Contains("code_challenge_method=S256", url.Query);
        Assert.Contains("acr_values=mfa", url.Query);
        Assert.Contains("prompt=login", url.Query);
        Assert.Contains("max_age=0", url.Query);
        sut.ReturnToken(sut.Sign(sut.Identity()));
        var result = await sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default);
        Assert.Equal("subject", result.Sub);
        var exchange = Assert.Single(sut.Handler.Requests, x => x.Path == "/connect/token");
        Assert.Contains("grant_type=authorization_code", exchange.Body);
        Assert.Contains("client_secret=credential-identity--code-redemption--", exchange.Body);
        Assert.Contains("code_verifier=" + SdkFixture.Verifier, exchange.Body);
        Assert.Single(sut.Handler.Requests, x => x.Path == "/.well-known/openid-configuration");
    }

    [Theory]
    [InlineData("issuer", "https://wrong.test")]
    [InlineData("authorization_endpoint", "https://wrong.test/authorize")]
    [InlineData("token_endpoint", "https://wrong.test/token")]
    [InlineData("jwks_uri", "https://wrong.test/jwks")]
    [InlineData("end_session_endpoint", "https://wrong.test/logout")]
    public async Task DiscoveryCannotRedirectToUnpinnedEndpoints(string property, string value)
    {
        using var sut = CreateSut();
        var discovery = SdkFixture.Discovery();
        discovery[property] = value;
        sut.Handler.Responses["/.well-known/openid-configuration"] = () => SdkFixture.Json(discovery);
        var failed = await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.CreateAuthorizationAsync(new AuthorizationRequest("state", "nonce", SdkFixture.Verifier), default));
        Assert.Equal("invalid_metadata", failed.Code);
        Assert.Single(sut.Handler.Requests);
    }

    [Theory]
    [InlineData("iss", "https://wrong.test")]
    [InlineData("aud", "wrong-client")]
    [InlineData("nonce", "wrong")]
    [InlineData("security_revision", 0)]
    [InlineData("auth_time", 1)]
    [InlineData("email", "private@example.test")]
    [InlineData("extra", "unsupported")]
    public async Task SignedIdentityTokenMustMatchExactClaims(string field, object value)
    {
        using var sut = CreateSut();
        var identity = sut.Identity();
        identity[field] = value;
        sut.ReturnToken(sut.Sign(identity));
        var redemption = new CodeRedemption("code", "nonce", SdkFixture.Verifier, SdkFixture.Start.AddSeconds(-2));
        var failed = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.RedeemAsync(redemption, default));
        Assert.Equal("invalid_token", failed.Code);
        Assert.Single(sut.Handler.Requests, x => x.Path == "/connect/token");
    }

    [Theory]
    [InlineData(60, true)]
    [InlineData(61, false)]
    public async Task ForcedAuthenticationPermitsOnlyBoundedClockSkew(int skew, bool accepted)
    {
        using var sut = CreateSut();
        var identity = sut.Identity();
        identity["auth_time"] = SdkFixture.Start.ToUnixTimeSeconds() - skew;
        sut.ReturnToken(sut.Sign(identity));
        var request = new CodeRedemption("code", "nonce", SdkFixture.Verifier, SdkFixture.Start);
        if (accepted)
        {
            var result = await sut.Protocol.RedeemAsync(request, default);
            Assert.Equal(identity["auth_time"], result.AuthTime);
            return;
        }
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.RedeemAsync(request, default));
    }

    [Fact]
    public async Task RejectsMissingMfaAndMalformedTokenAndNeverRetriesSpentCode()
    {
        using var sut = CreateSut();
        var identity = sut.Identity();
        identity["amr"] = new[] { "password" };
        sut.ReturnToken(sut.Sign(identity));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default));
        sut.ReturnToken("bad.jwt");
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("another", "nonce", SdkFixture.Verifier), default));
        sut.Handler.Responses["/connect/token"] = () => SdkFixture.Raw("""{"code":"unavailable"}""", HttpStatusCode.ServiceUnavailable);
        var failure = await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("third", "nonce", SdkFixture.Verifier), default));
        Assert.Equal("unavailable", failure.Code);
        Assert.Equal(3, sut.Handler.Requests.Count(x => x.Path == "/connect/token"));
    }

    [Fact]
    public async Task DuplicateClaimsAndAudienceArrayAreRejectedBeforeAccess()
    {
        using var sut = CreateSut();
        var header = Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes("""{"alg":"RS256","typ":"JWT","kid":"oidc"}"""));
        var payload = Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes("""{"iss":"one","iss":"two"}"""));
        sut.ReturnToken(SdkFixture.SignRaw(header, payload, sut.Oidc));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default));
        var identity = sut.Identity();
        identity["aud"] = new[] { SdkFixture.ClientId, "other" };
        sut.ReturnToken(sut.Sign(identity));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("another", "nonce", SdkFixture.Verifier), default));
    }

    [Theory]
    [InlineData("Issuer", "https://issuer.test/")]
    [InlineData("PublicOrigin", "https://localhost")]
    [InlineData("ReceiverOrigin", "https://localhost")]
    [InlineData("DeniedKeyIds:0", "bad key")]
    [InlineData("CallbackPath", "//evil.test")]
    [InlineData("Product", "Messages")]
    [InlineData("CredentialReferences:Status", "identity--status-query--foreign")]
    [InlineData("StatusFreshnessSeconds", "301")]
    public void InvalidDeploymentOptionsAreRejected(string key, string value)
    {
        var settings = SdkFixture.ValidSettings();
        settings[key] = value;
        var config = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        var services = new ServiceCollection();
        services.AddSankravIdentityClient(config);
        using var provider = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<IdentityClientOptions>>().Value);
    }
}
