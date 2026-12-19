using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Domain.Unit.Tests;

public sealed class ClientRegistrationAndKeyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);

    private static ClientRegistrationSpec ValidWebSpec() =>
        new(
            "10000000-0000-0000-0000-000000000001",
            "stub-web",
            "stub",
            "web",
            "local",
            ClientRegistration.ConfidentialType,
            "Sankrav Stub Web",
            ["https://stub.sankrav.test/signin-callback"],
            ["https://stub.sankrav.test/signout-callback"],
            "https://stub.sankrav.test/internal/identity/backchannel-logout",
            "https://stub.sankrav.test/internal/identity/events",
            ["openid", "profile", "email"],
            ["stub-web"],
            "identity-platform",
            false,
            "system:seed");

    [Fact]
    public void ClientRegistration_ValidatesConfidentialPublicAndExactUriInvariants()
    {
        var web = ClientRegistration.Create(ValidWebSpec(), Now);
        Assert.False(web.IsError);
        Assert.True(web.Value.IsConfidential);
        Assert.True(web.Value.HasRedirectUri("https://stub.sankrav.test/signin-callback"));
        Assert.False(web.Value.HasRedirectUri("https://stub.sankrav.test/signin-callback?extra=1"));
        Assert.True(web.Value.HasLogoutUri("https://stub.sankrav.test/signout-callback"));
        Assert.True(web.Value.AllowsScope("email"));
        Assert.False(web.Value.AllowsScope("phone"));

        var nativeSpec = ValidWebSpec() with
        {
            ClientId = "stub-native",
            Platform = "native",
            ClientType = ClientRegistration.PublicType,
            KeyReferences = [],
            BackchannelLogoutUri = null,
            EventEndpointUri = null,
        };
        var native = ClientRegistration.Create(nativeSpec, Now);
        Assert.False(native.IsError);
        Assert.False(native.Value.IsConfidential);

        Assert.True(web.Value.SetDisabled(true, " ", Now).IsError);
        Assert.False(web.Value.SetDisabled(true, "ops:alice", Now.AddMinutes(1)).IsError);
        Assert.True(web.Value.Disabled);
        Assert.Equal("ops:alice", web.Value.UpdatedBy);
    }

    [Theory]
    [InlineData("https://*.sankrav.test/callback", Errors.Oidc.WildcardUriForbiddenCode)]
    [InlineData("http://stub.sankrav.test/callback", Errors.Oidc.InvalidRedirectUriCode)]
    [InlineData("https://127.0.0.1/callback", Errors.Oidc.InvalidRedirectUriCode)]
    [InlineData("https://localhost/callback", Errors.Oidc.InvalidRedirectUriCode)]
    [InlineData("sankrav://native/callback", Errors.Oidc.InvalidRedirectUriCode)]
    [InlineData("https://stub.sankrav.test/callback?a=1", Errors.Oidc.InvalidRedirectUriCode)]
    [InlineData("https://stub.sankrav.test/callback#frag", Errors.Oidc.InvalidRedirectUriCode)]
    [InlineData("", Errors.Oidc.InvalidRedirectUriCode)]
    public void ClientRegistration_RejectsWildcardNonHttpsLoopbackAndQueryUris(string badUri, string expectedCode)
    {
        var result = ClientRegistration.Create(ValidWebSpec() with { RedirectUris = [badUri] }, Now);
        Assert.True(result.IsError);
        Assert.Equal(expectedCode, result.FirstError.Code);

        var logoutResult = ClientRegistration.Create(ValidWebSpec() with { LogoutUris = [badUri] }, Now);
        Assert.True(logoutResult.IsError);
        Assert.Equal(expectedCode, logoutResult.FirstError.Code);
    }

    [Fact]
    public void ClientRegistration_RejectsForbiddenProductsKeyMismatchAndInvalidScopes()
    {
        var admin = ClientRegistration.Create(ValidWebSpec() with { Product = "licensing-admin" }, Now);
        Assert.Equal(Errors.Oidc.ForbiddenClientProductCode, admin.FirstError.Code);

        var garageApple = ClientRegistration.Create(
            ValidWebSpec() with { Product = "garage", Platform = "apple" },
            Now);
        Assert.Equal(Errors.Oidc.ForbiddenClientProductCode, garageApple.FirstError.Code);

        var confNoKey = ClientRegistration.Create(ValidWebSpec() with { KeyReferences = [] }, Now);
        Assert.Equal(Errors.Oidc.InvalidClientTypeCode, confNoKey.FirstError.Code);

        var pubWithKey = ClientRegistration.Create(
            ValidWebSpec() with { ClientType = ClientRegistration.PublicType, KeyReferences = ["k1"] },
            Now);
        Assert.Equal(Errors.Oidc.InvalidClientTypeCode, pubWithKey.FirstError.Code);

        var badScope = ClientRegistration.Create(ValidWebSpec() with { Scopes = ["openid", "admin"] }, Now);
        Assert.Equal(Errors.Oidc.ClientMetadataInvalidCode, badScope.FirstError.Code);

        var noOpenId = ClientRegistration.Create(ValidWebSpec() with { Scopes = ["profile"] }, Now);
        Assert.Equal(Errors.Oidc.ClientMetadataInvalidCode, noOpenId.FirstError.Code);

        var badBackchannel = ClientRegistration.Create(
            ValidWebSpec() with { BackchannelLogoutUri = "http://insecure.test/logout" },
            Now);
        Assert.Equal(Errors.Oidc.InvalidRedirectUriCode, badBackchannel.FirstError.Code);

        var badEventUri = ClientRegistration.Create(
            ValidWebSpec() with { EventEndpointUri = "https://*.sankrav.test/events" },
            Now);
        Assert.Equal(Errors.Oidc.WildcardUriForbiddenCode, badEventUri.FirstError.Code);

        var missingOwner = ClientRegistration.Create(ValidWebSpec() with { Owner = " " }, Now);
        Assert.Equal(Errors.Oidc.ClientMetadataInvalidCode, missingOwner.FirstError.Code);

        var badType = ClientRegistration.Create(ValidWebSpec() with { ClientType = "hybrid" }, Now);
        Assert.Equal(Errors.Oidc.InvalidClientTypeCode, badType.FirstError.Code);
    }

    [Fact]
    public void KeyReferenceRecord_TracksLifecycleTimestampsAndEnforcesOneWayDenial()
    {
        var created = KeyReferenceRecord.Create("kid-2026-02", "RS256", SigningKeyState.Next, Now);
        Assert.False(created.IsError);
        var key = created.Value;
        Assert.Null(key.ActivatedAtUtc);
        Assert.Null(key.RetiredAtUtc);
        Assert.Null(key.DeniedAtUtc);

        var activatedAt = Now.AddHours(2);
        Assert.False(key.TransitionTo(SigningKeyState.Current, activatedAt).IsError);
        Assert.Equal(activatedAt, key.ActivatedAtUtc);

        var retiredAt = Now.AddDays(90);
        Assert.False(key.TransitionTo(SigningKeyState.Previous, retiredAt).IsError);
        Assert.Equal(retiredAt, key.RetiredAtUtc);

        var deniedAt = Now.AddDays(91);
        Assert.False(key.TransitionTo(SigningKeyState.Denied, deniedAt).IsError);
        Assert.Equal(deniedAt, key.DeniedAtUtc);

        var reinstate = key.TransitionTo(SigningKeyState.Current, Now.AddDays(92));
        Assert.True(reinstate.IsError);
        Assert.Equal(Errors.KeyCustody.KeyRevokedCode, reinstate.FirstError.Code);
    }

    [Fact]
    public void OidcErrorCatalogue_ExposesExpectedErrorCodes()
    {
        Assert.Equal(Errors.Oidc.ClientNotFoundCode, Errors.Oidc.ClientNotFound.Code);
        Assert.Equal(Errors.Oidc.ClientDisabledCode, Errors.Oidc.ClientDisabled.Code);
        Assert.Equal(Errors.Oidc.ForbiddenClaimAttemptCode, Errors.Oidc.ForbiddenClaimAttempt.Code);
        Assert.Equal(Errors.Oidc.InvalidProtocolRequestCode, Errors.Oidc.InvalidProtocolRequest.Code);
        Assert.Equal(Errors.Oidc.InvalidGrantCode, Errors.Oidc.InvalidGrant.Code);
        Assert.Equal(Errors.Oidc.UnsupportedGrantTypeCode, Errors.Oidc.UnsupportedGrantType.Code);
        Assert.Equal(Errors.Oidc.InvalidClientCredentialsCode, Errors.Oidc.InvalidClientCredentials.Code);
        Assert.Equal(Errors.Oidc.InteractionRequiredCode, Errors.Oidc.InteractionRequired.Code);
        Assert.Equal(Errors.Oidc.ContactRequiredCode, Errors.Oidc.ContactRequired.Code);
        Assert.Equal(Errors.Oidc.StaleRevisionCode, Errors.Oidc.StaleRevision.Code);
        Assert.Equal(Errors.Oidc.KeyStateTransitionInvalidCode, Errors.Oidc.KeyStateTransitionInvalid.Code);
    }
}
