using Microsoft.Extensions.Options;

namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class RequestedClaimsTests
{
    private static SdkFixture CreateSut(string scopes = "openid profile email")
    {
        var sut = new SdkFixture();
        var names = scopes.Split(' ');
        for (var i = 0; i < names.Length; i++)
        {
            sut.Configuration[$"Scopes:{i}"] = names[i];
        }
        return sut;
    }

    [Fact]
    public async Task InvitationAuthorizationRequestsOnlyOpenIdAndRequiresMfa()
    {
        using var sut = CreateSut();
        var request = new AuthorizationRequest("state", "nonce", SdkFixture.Verifier) { Invitation = true };
        var uri = await sut.Protocol.CreateAuthorizationAsync(request, default);
        Assert.Contains("scope=openid&", uri.Query + "&");
        Assert.Contains("require_mfa=true", uri.Query);
    }

    [Theory]
    [InlineData("openid")]
    [InlineData("openid email")]
    [InlineData("openid profile")]
    [InlineData("openid profile email")]
    public async Task ExplicitScopesReplaceDefaultsAndOnlyOptInToRequestedClaims(string scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        using var sut = CreateSut(scopes);
        var url = await sut.Protocol.CreateAuthorizationAsync(new AuthorizationRequest("state", "nonce", SdkFixture.Verifier), default);
        Assert.Contains("scope=" + Uri.EscapeDataString(scopes) + "&", url.Query + "&");
        Assert.Contains("acr_values=mfa", url.Query);
        Assert.DoesNotContain("required_verified_email", url.Query);
        Assert.DoesNotContain("shared_device", url.Query);
        var claims = sut.Identity();
        if (scopes.Contains("profile", StringComparison.Ordinal))
        {
            claims["name"] = "Test Person";
        }
        if (scopes.Contains("email", StringComparison.Ordinal))
        {
            claims["email"] = "person@example.test";
            claims["email_verified"] = true;
        }
        sut.ReturnToken(sut.Sign(claims));
        var identity = await sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default);
        Assert.Equal(claims.ContainsKey("email"), identity.EmailVerified == true);
        Assert.Equal(claims.ContainsKey("name"), identity.Name != null);
    }

    [Theory]
    [InlineData("email")]
    [InlineData("openid openid")]
    [InlineData("openid phone")]
    [InlineData("openid email profile profile")]
    public async Task InvalidScopeListsFailClosed(string scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        using var sut = CreateSut(scopes);
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            sut.Protocol.CreateAuthorizationAsync(new AuthorizationRequest("state", "nonce", SdkFixture.Verifier), default));
    }

    [Fact]
    public async Task GuidedMfaIsPerStartAndNeverDuplicatesOrWeakensConfiguredRequirements()
    {
        using var sut = CreateSut();
        sut.Configuration["RequiredMethods:0"] = "password";
        var basic = new AuthorizationRequest("state", "nonce", SdkFixture.Verifier);
        var guided = await sut.Protocol.CreateAuthorizationAsync(basic with { RequireMfa = true }, default);
        Assert.Contains("require_mfa=true", guided.Query);
        Assert.Contains("acr_values=password%20mfa", guided.Query);
        Assert.DoesNotContain("prompt=login", guided.Query);
        var original = await sut.Protocol.CreateAuthorizationAsync(basic, default);
        Assert.DoesNotContain("require_mfa", original.Query);
        Assert.Contains("acr_values=password&", original.Query + "&");
    }

    [Fact]
    public async Task MissingRequiredVerifiedEmailReturnsOnlyTheContactErrorAfterProofValidation()
    {
        using var sut = CreateSut();
        sut.Configuration["RequireVerifiedEmail"] = "true";
        sut.ReturnToken(sut.Sign(sut.Identity()));
        var request = new CodeRedemption("code", "nonce", SdkFixture.Verifier);
        var contact = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Protocol.RedeemAsync(request, default));
        Assert.Equal("contact_required", contact.Code);
        var invalid = await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(request with { Nonce = "incorrect" }, default));
        Assert.Equal("invalid_token", invalid.Code);
    }

    [Theory]
    [InlineData("name", " ")]
    [InlineData("name", "person\r")]
    [InlineData("email", "bad")]
    [InlineData("email", "Test <person@example.test>")]
    [InlineData("email_verified", false)]
    [InlineData("phone_number", "123")]
    public async Task RequestedProfilesRejectInvalidOrUnverifiedClaims(string key, object value)
    {
        using var sut = CreateSut();
        var claims = sut.Identity();
        claims["email"] = "person@example.test";
        claims["email_verified"] = true;
        claims[key] = value;
        sut.ReturnToken(sut.Sign(claims));
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Protocol.RedeemAsync(new CodeRedemption("code", "nonce", SdkFixture.Verifier), default));
    }
}
