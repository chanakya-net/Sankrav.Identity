using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class Events
    {
        public const string BatchLimitExceededCode = "Events.BatchLimitExceeded";
        public const string InvalidRequestCode = "Events.InvalidRequest";
        public const string SignalNotLinkedCode = "Events.SignalNotLinked";
        public const string SignalConflictCode = "Events.SignalConflict";
        public const string SignalInvalidCode = "Events.SignalInvalid";
        public const string SessionNotBoundCode = "Events.SessionNotBound";
        public const string SigningKeyUnavailableCode = "Events.SigningKeyUnavailable";
        public const string PayloadTooLargeCode = "Events.PayloadTooLarge";
        public const string ServiceUnavailableCode = "Events.ServiceUnavailable";
        public const string AccountTransitionInvalidCode = "Events.AccountTransitionInvalid";
        public const string DeliveryControlInvalidCode = "Events.DeliveryControlInvalid";
        public const string ReplayRangeInvalidCode = "Events.ReplayRangeInvalid";

        public static Error BatchLimitExceeded =>
            Error.Validation(BatchLimitExceededCode, "The request exceeds the maximum batch limit.");

        public static Error InvalidRequest =>
            Error.Validation(InvalidRequestCode, "The request payload or query parameters are invalid.");

        public static Error SignalNotLinked =>
            Error.Forbidden(SignalNotLinkedCode, "The subject is not linked to the calling product.");

        public static Error SignalConflict =>
            Error.Conflict(SignalConflictCode, "The signal identifier was already used with different details.");

        public const string SignalThrottledCode = "Events.SignalThrottled";
        public const string SignalCapacityCode = "Events.SignalCapacity";
        public static Error SignalThrottled => Error.Failure(SignalThrottledCode, "Signal traffic limit reached.");
        public static Error SignalCapacity => Error.Failure(SignalCapacityCode, "Signal processing suspended.");

        public static Error SignalInvalid =>
            Error.Validation(SignalInvalidCode, "The signal payload is invalid.");

        public static Error SessionNotBound =>
            Error.Forbidden(SessionNotBoundCode, "The session is not bound to the calling product.");

        public static Error SigningKeyUnavailable =>
            Error.Failure(SigningKeyUnavailableCode, "No active non-denied event signing key is available.");

        public static Error PayloadTooLarge =>
            Error.Validation(PayloadTooLargeCode, "The serialized event payload exceeds the 4096-byte limit.");

        public static Error ServiceUnavailable =>
            Error.Failure(ServiceUnavailableCode, "The session or event store is temporarily unavailable.");

        public static Error AccountTransitionInvalid =>
            Error.Conflict(AccountTransitionInvalidCode, "The requested account lifecycle transition is not valid.");

        public static Error DeliveryControlInvalid =>
            Error.Validation(DeliveryControlInvalidCode, "The delivery control scope or key is invalid.");

        public static Error ReplayRangeInvalid =>
            Error.Validation(ReplayRangeInvalidCode, "The replay product or stream position range is invalid.");
    }
}
