namespace Sankrav.Identity.Application.Invitations;

public sealed class InvitationThrottledException : Exception
{
    public InvitationThrottledException() : base("Invitation rate limit reached.")
    {
    }

    public InvitationThrottledException(string message) : base(message)
    {
    }

    public InvitationThrottledException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
