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

        public static Error DependencyUnmet =>
            Error.Conflict("FeatureSwitch.DependencyUnmet", "A required policy dependency is unavailable.");

        public const string ChangedCode = "FeatureSwitch.Changed";

        public static Error Changed =>
            Error.Conflict(ChangedCode, "This switch changed during the update. Reload it before retrying.");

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
