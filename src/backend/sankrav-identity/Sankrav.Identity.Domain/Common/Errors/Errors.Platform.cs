using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class Platform
    {
        public const string SchemaVersionMismatchCode = "Platform.SchemaVersionMismatch";
        public const string DatabaseUnavailableCode = "Platform.DatabaseUnavailable";
        public const string SecretStoreUnavailableCode = "Platform.SecretStoreUnavailable";
        public const string KeyRingUnavailableCode = "Platform.KeyRingUnavailable";
        public const string SigningKeyUnavailableCode = "Platform.SigningKeyUnavailable";
        public const string InvalidIssuerUriCode = "Platform.InvalidIssuerUri";
        public const string AntiforgeryInvalidCode = "Platform.AntiforgeryInvalid";

        public static Error SchemaVersionMismatch =>
            Error.Failure(
                SchemaVersionMismatchCode,
                "The required database migration is not applied.");

        public static Error DatabaseUnavailable =>
            Error.Failure(
                DatabaseUnavailableCode,
                "The identity database is unavailable.");

        public static Error SecretStoreUnavailable =>
            Error.Failure(
                SecretStoreUnavailableCode,
                "The secret store is unavailable.");

        public static Error KeyRingUnavailable =>
            Error.Failure(
                KeyRingUnavailableCode,
                "The data protection key ring is unavailable.");

        public static Error SigningKeyUnavailable =>
            Error.Failure(
                SigningKeyUnavailableCode,
                "The active signing or encryption key material is unavailable.");

        public static Error InvalidIssuerUri =>
            Error.Validation(
                InvalidIssuerUriCode,
                "The configured issuer must be an absolute HTTPS URI without a query or fragment.");
    }
}
