using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Application.Unit.Tests;

public sealed class ApplicationTestPolicyTests
{
    [Theory]
    [InlineData(null, false, null, false, ApplicationTestStep.Wait)]
    [InlineData(null, false, false, false, ApplicationTestStep.Wait)]
    [InlineData("active", false, true, true, ApplicationTestStep.Wait)]
    [InlineData("active", true, null, true, ApplicationTestStep.Wait)]
    [InlineData("active", true, true, false, ApplicationTestStep.Wait)]
    [InlineData("active", true, true, true, ApplicationTestStep.CloseAccount)]
    [InlineData("active", true, false, true, ApplicationTestStep.Fail)]
    public void OpenTest_ClosesTheAccountOnlyAfterEveryStep(
        string? account, bool signedIn, bool? reported, bool linked, ApplicationTestStep expected)
    {
        var decision = CreateSut(account, signedIn, reported, linked);
        Assert.Equal(expected, decision.Step);
        Assert.Equal(expected == ApplicationTestStep.Fail, decision.Failure is not null);
    }

    [Theory]
    [InlineData(null, false, null, "not used in time")]
    [InlineData("active", false, null, "did not sign in")]
    [InlineData("active", true, null, "did not report that the sign-in worked")]
    [InlineData("active", true, true, "did not report its new account link")]
    public void ExpiredTest_NamesTheMissingStep(string? account, bool signedIn, bool? reported, string reason)
    {
        var decision = CreateSut(account, signedIn, reported, linked: false, expired: true);
        Assert.Equal(ApplicationTestStep.Fail, decision.Step);
        Assert.Contains(reason, decision.Failure, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("pending", false, false, ApplicationTestStep.Wait)]
    [InlineData("pending", false, true, ApplicationTestStep.Fail)]
    [InlineData("delivered", false, false, ApplicationTestStep.Pass)]
    [InlineData("delivered", true, false, ApplicationTestStep.Wait)]
    [InlineData("delivered", true, true, ApplicationTestStep.Fail)]
    [InlineData("quarantined", false, false, ApplicationTestStep.Fail)]
    [InlineData("logout_paused", false, false, ApplicationTestStep.Fail)]
    public void ClosedAccount_PassesOnlyAfterItsMessageIsApplied(
        string delivery, bool confirmation, bool expired, ApplicationTestStep expected)
    {
        var facts = new ApplicationTestFacts(expired, Current: true, "closed", SignedIn: true, Reported: true)
        {
            Linked = true,
            Delivery = delivery,
            AwaitsConfirmation = confirmation,
        };
        Assert.Equal(expected, ApplicationTestPolicy.Next(facts).Step);
    }

    [Fact]
    public void ReplacedRegistration_FailsAndOnlyReservedAddressesBelongToTests()
    {
        var facts = new ApplicationTestFacts(Expired: false, Current: false, "active", SignedIn: true, Reported: true);
        Assert.Equal(ApplicationTestStep.Fail, ApplicationTestPolicy.Next(facts).Step);
        Assert.True(ApplicationTestPolicy.IsTestEmail("test-1@identity-test.invalid"));
        Assert.False(ApplicationTestPolicy.IsTestEmail("asha@example.com"));
        Assert.False(ApplicationTestPolicy.IsTestEmail(null));
    }

    private static ApplicationTestDecision CreateSut(
        string? account, bool signedIn, bool? reported, bool linked, bool expired = false) =>
        ApplicationTestPolicy.Next(new ApplicationTestFacts(expired, Current: true, account, signedIn, reported) { Linked = linked });
}
