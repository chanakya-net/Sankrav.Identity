namespace Sankrav.Identity.Application.Publishing;

/// <summary>The temporary account that one built-in test uses. It has no password and closes when the test ends.</summary>
public sealed record TestAccount(Guid Id, long SecurityRevision, string ClientId);

/// <summary>Proves a new or changed application with a temporary account, without any code for that application.</summary>
public interface IApplicationTests
{
    /// <summary>Reads the application of an unused link, so the page can explain what will happen.</summary>
    Task<string?> FindClientAsync(string ticket, CancellationToken ct);

    /// <summary>Uses the link once and creates its temporary account.</summary>
    Task<TestAccount?> ClaimAsync(string ticket, CancellationToken ct);

    Task<bool> AdmitsAsync(string clientId, Guid accountId, CancellationToken ct);

    /// <summary>Records progress, closes finished accounts and returns the number of tests that are still open.</summary>
    Task<int> AdvanceAsync(CancellationToken ct);
}

public enum ApplicationTestStep
{
    Wait = 0,
    CloseAccount = 1,
    Pass = 2,
    Fail = 3,
}

/// <param name="Current">The tested registration is still the active one.</param>
/// <param name="Reported">The sign-in result that the application itself sent.</param>
/// <param name="Delivery">Delivery status of the message that the account closed.</param>
public sealed record ApplicationTestFacts(
    bool Expired,
    bool Current,
    string? AccountStatus,
    bool SignedIn,
    bool? Reported)
{
    public bool Linked { get; init; }
    public string? Delivery { get; init; }
    public bool AwaitsConfirmation { get; init; }
}

public sealed record ApplicationTestDecision(ApplicationTestStep Step, string? Failure = null);

public static class ApplicationTestPolicy
{
    /// <summary>No real address can end this way, so a customer account can never look like a test account.</summary>
    public const string EmailDomain = "@identity-test.invalid";

    private static readonly ApplicationTestDecision Waiting = new(ApplicationTestStep.Wait);

    public static bool IsTestEmail(string? email) =>
        email?.EndsWith(EmailDomain, StringComparison.OrdinalIgnoreCase) == true;

    public static ApplicationTestDecision Next(ApplicationTestFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        if (facts.AccountStatus == "closed")
        {
            return AfterClosing(facts);
        }

        if (!facts.Current)
        {
            return Fail("A newer version of this application replaced the one under test.");
        }

        // Before the account exists, a failed result still belongs to the previous test.
        if (facts is { AccountStatus: not null, Reported: false })
        {
            return Fail("The application reported that the test sign-in failed.");
        }

        if (facts.Expired)
        {
            return Fail(MissingStep(facts));
        }

        return facts is { SignedIn: true, Reported: true, Linked: true }
            ? new ApplicationTestDecision(ApplicationTestStep.CloseAccount)
            : Waiting;
    }

    private static ApplicationTestDecision AfterClosing(ApplicationTestFacts facts)
    {
        if (facts.Delivery is "quarantined" or "logout_paused")
        {
            return Fail("The application did not accept the message that the account closed.");
        }

        if (facts is { Delivery: "delivered", AwaitsConfirmation: false })
        {
            return new ApplicationTestDecision(ApplicationTestStep.Pass);
        }

        if (!facts.Expired)
        {
            return Waiting;
        }

        return Fail(facts.Delivery == "delivered"
            ? "The application did not confirm that it applied the account message."
            : "The application did not receive the message that the account closed.");
    }

    private static string MissingStep(ApplicationTestFacts facts)
    {
        if (facts.AccountStatus is null)
        {
            return "The test link was not used in time.";
        }

        if (!facts.SignedIn)
        {
            return "The test account did not sign in to the application in time.";
        }

        return facts.Reported is null
            ? "The application did not report that the sign-in worked."
            : "The application did not report its new account link.";
    }

    private static ApplicationTestDecision Fail(string reason) => new(ApplicationTestStep.Fail, reason);
}
