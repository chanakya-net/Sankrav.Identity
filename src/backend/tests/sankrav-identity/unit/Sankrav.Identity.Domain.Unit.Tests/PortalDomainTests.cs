using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Domain.Unit.Tests;

public sealed class PortalDomainTests
{
    [Fact]
    public void PortalErrorsAndSwitches_ExposeExpectedCatalogueValuesAndSharedDeviceMetadata()
    {
        Assert.Equal("Portal.InvalidMfaCode", Errors.Portal.InvalidMfaCode.Code);
        Assert.Equal("Portal.MfaLockedOut", Errors.Portal.MfaLockedOut.Code);
        Assert.Equal("Portal.MfaLockedOutUntil", Errors.Portal.MfaLockedOutUntil(DateTimeOffset.UtcNow).Code);
        Assert.Equal("Portal.MfaEnrollmentDisabled", Errors.Portal.MfaEnrollmentDisabled.Code);
        Assert.Equal("Portal.MfaAlreadyEnrolled", Errors.Portal.MfaAlreadyEnrolled.Code);
        Assert.Equal("Portal.MfaNotEnrolled", Errors.Portal.MfaNotEnrolled.Code);
        Assert.Equal("Portal.InvalidRecoveryCode", Errors.Portal.InvalidRecoveryCode.Code);
        Assert.Equal("Portal.LastSignInMethod", Errors.Portal.LastSignInMethod.Code);
        Assert.Equal("Portal.FreshProofRequired", Errors.Portal.FreshProofRequired.Code);
        Assert.Equal("Portal.StrongerProofRequired", Errors.Portal.StrongerProofRequired.Code);
        Assert.Equal("Portal.InvalidProfile", Errors.Portal.InvalidProfile.Code);
        Assert.Equal("Portal.UnsupportedLocale", Errors.Portal.UnsupportedLocale.Code);
        Assert.Equal("Portal.SessionNotFound", Errors.Portal.SessionNotFound.Code);
        Assert.Equal("Portal.SessionsUnavailable", Errors.Portal.SessionsUnavailable.Code);
        Assert.Equal("Portal.EmailCannotBeAdded", Errors.Portal.EmailCannotBeAdded.Code);
        Assert.Equal("Portal.PasskeysDisabled", Errors.Portal.PasskeysDisabled.Code);

        Assert.Equal("mfa_enrollment_available", FeatureSwitch.MfaEnrollmentAvailable);
        Assert.Equal("mfa_customer_mandatory", FeatureSwitch.MfaCustomerMandatory);
        Assert.Equal("passkeys", FeatureSwitch.Passkeys);

        var created = ClientRegistration.Create(
            new ClientRegistrationSpec(
                "app-1",
                "garage-web-local",
                "garage",
                "web",
                "local",
                ClientRegistration.ConfidentialType,
                "Sankrav Garage",
                ["https://garage.sankrav.test/api/identity/callback"],
                ["https://garage.sankrav.test/signout"],
                null,
                null,
                ["openid", "profile", "email"],
                ["garage-web-local"],
                "garage-engineering",
                false,
                "system:seed",
                SharedDeviceDefault: true),
            DateTimeOffset.UtcNow);
        Assert.False(created.IsError);
        Assert.True(created.Value.SharedDeviceDefault);
        Assert.Equal("https://garage.sankrav.test", created.Value.PrimaryOrigin());
    }
}
