using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class Delivery
    {
        public const string RecipientRequiredCode = "Delivery.RecipientRequired";
        public const string RecipientDomainNotAllowedCode = "Delivery.RecipientDomainNotAllowed";
        public const string RecipientPrefixNotAllowedCode = "Delivery.RecipientPrefixNotAllowed";
        public const string SubjectRequiredCode = "Delivery.SubjectRequired";
        public const string BodyRequiredCode = "Delivery.BodyRequired";
        public const string SinkUnavailableCode = "Delivery.SinkUnavailable";
        public const string ChannelDisabledCode = "Delivery.ChannelDisabled";

        public static Error RecipientRequired =>
            Error.Validation(
                RecipientRequiredCode,
                "A recipient address or phone number is required.");

        public static Error RecipientDomainNotAllowed =>
            Error.Validation(
                RecipientDomainNotAllowedCode,
                "The recipient domain is not permitted in this environment.");

        public static Error RecipientPrefixNotAllowed =>
            Error.Validation(
                RecipientPrefixNotAllowedCode,
                "The recipient phone prefix is not permitted in this environment.");

        public static Error SubjectRequired =>
            Error.Validation(
                SubjectRequiredCode,
                "A subject is required for email delivery.");

        public static Error BodyRequired =>
            Error.Validation(
                BodyRequiredCode,
                "A message body is required for delivery.");

        public static Error SinkUnavailable =>
            Error.Failure(
                SinkUnavailableCode,
                "The outbound delivery sink is unavailable.");

        public static Error ChannelDisabled =>
            Error.Failure(
                ChannelDisabledCode,
                "The requested delivery channel is disabled.");
    }
}
