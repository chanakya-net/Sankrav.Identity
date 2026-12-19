using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class Portal
    {
        public static Error InvalidMfaCode => Error.Validation(
            "Portal.InvalidMfaCode",
            "The verification code is not valid. Check your authenticator app and try again.");

        public static Error MfaLockedOut => Error.Failure(
            "Portal.MfaLockedOut",
            "Too many incorrect verification codes. Wait a few minutes and try again.");

        public static Error MfaLockedOutUntil(DateTimeOffset untilUtc)
        {
            var ist = untilUtc.ToOffset(TimeSpan.FromMinutes(330))
                .ToString("yyyy-MM-dd HH:mm 'IST'", System.Globalization.CultureInfo.InvariantCulture);
            return Error.Failure(
                "Portal.MfaLockedOutUntil",
                $"Too many incorrect verification codes. Try again after {ist}.",
                new Dictionary<string, object>(StringComparer.Ordinal) { ["lockoutUntil"] = ist });
        }

        public static Error MfaEnrollmentDisabled => Error.Forbidden(
            "Portal.MfaEnrollmentDisabled",
            "Authenticator enrollment is currently unavailable.");

        public static Error MfaAlreadyEnrolled => Error.Conflict(
            "Portal.MfaAlreadyEnrolled",
            "An authenticator app is already enrolled on this account.");

        public static Error MfaNotEnrolled => Error.NotFound(
            "Portal.MfaNotEnrolled",
            "No authenticator app is enrolled on this account.");

        public static Error InvalidRecoveryCode => Error.Validation(
            "Portal.InvalidRecoveryCode",
            "That recovery code is invalid or has already been used.");

        public static Error LastSignInMethod => Error.Conflict(
            "Portal.LastSignInMethod",
            "Add another sign-in method before removing this one.");

        public static Error FreshProofRequired => Error.Unauthorized(
            "Portal.FreshProofRequired",
            "Verify your identity again before continuing.");

        public static Error StrongerProofRequired => Error.Unauthorized(
            "Portal.StrongerProofRequired",
            "Additional verification is required before continuing.");

        public static Error InvalidProfile => Error.Validation(
            "Portal.InvalidProfile",
            "Check your profile details and try again.");

        public static Error UnsupportedLocale => Error.Validation(
            "Portal.UnsupportedLocale",
            "Choose one of the supported languages.");

        public static Error SessionNotFound => Error.NotFound(
            "Portal.SessionNotFound",
            "That session is no longer active.");

        public static Error SessionsUnavailable => Error.Failure(
            "Portal.SessionsUnavailable",
            "Session details are temporarily unavailable. Please try again shortly.");

        public static Error EmailCannotBeAdded => Error.Conflict(
            "Portal.EmailCannotBeAdded",
            "This email address cannot be added to this account.");

        public static Error PasskeysDisabled => Error.Forbidden(
            "Portal.PasskeysDisabled",
            "Passkeys are not enabled.");
    }
}
