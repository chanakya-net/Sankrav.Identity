using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class Account
    {
        public static Error Invalid => Error.Unauthorized("Account.Invalid", "Unable to sign in. Check your details and try again.");
        public static Error Restart => Error.Validation("Account.Restart", "Unable to verify. Start again.");
        public static Error Policy => Error.Validation("Account.Policy", "Choose a longer password that has not appeared in a breach.");
        public static Error Review => Error.Forbidden("Account.RecoveryReview", "Contact support for recovery review.");
        public static Error Recent => Error.Unauthorized("Account.Recent", "Sign in again before making changes.");
        public static Error Unavailable => Error.Failure("Account.Unavailable", "Please try again later.");
    }
}
