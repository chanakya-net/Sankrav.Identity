using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class FeatureSwitch
    {
        public const string NameRequiredCode = "FeatureSwitch.NameRequired";
        public const string ActorRequiredCode = "FeatureSwitch.ActorRequired";
        public const string ReasonRequiredCode = "FeatureSwitch.ReasonRequired";
        public const string NotFoundCode = "FeatureSwitch.NotFound";

        public static Error NameRequired =>
            Error.Validation(
                NameRequiredCode,
                "Feature switch name is required.");

        public static Error ActorRequired =>
            Error.Validation(
                ActorRequiredCode,
                "An operator or system actor identifier is required to change a feature switch.");

        public static Error ReasonRequired =>
            Error.Validation(
                ReasonRequiredCode,
                "A reason is required to change a feature switch.");

        public static Error NotFound =>
            Error.NotFound(
                NotFoundCode,
                "The requested feature switch does not exist.");
    }
}
