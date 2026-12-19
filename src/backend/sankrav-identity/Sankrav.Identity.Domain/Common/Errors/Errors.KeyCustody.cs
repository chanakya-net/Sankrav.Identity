using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class KeyCustody
    {
        public const string KeyIdRequiredCode = "KeyCustody.KeyIdRequired";
        public const string KeyNotFoundCode = "KeyCustody.KeyNotFound";
        public const string KeyMaterialInvalidCode = "KeyCustody.KeyMaterialInvalid";
        public const string VaultAccessDeniedCode = "KeyCustody.VaultAccessDenied";
        public const string KeyRevokedCode = "KeyCustody.KeyRevoked";
        public const string PrivateMaterialForbiddenCode = "KeyCustody.PrivateMaterialForbidden";
        public const string CredentialNotFoundCode = "KeyCustody.CredentialNotFound";
        public const string CredentialScopeRequiredCode = "KeyCustody.CredentialScopeRequired";

        public static Error KeyIdRequired =>
            Error.Validation(
                KeyIdRequiredCode,
                "A non-empty key identifier is required.");

        public static Error KeyNotFound =>
            Error.NotFound(
                KeyNotFoundCode,
                "The requested key identifier was not found in secret storage.");

        public static Error KeyMaterialInvalid =>
            Error.Failure(
                KeyMaterialInvalidCode,
                "The key material loaded from secret storage is invalid.");

        public static Error VaultAccessDenied =>
            Error.Failure(
                VaultAccessDeniedCode,
                "The vault denied access to the requested secret.");

        public static Error KeyRevoked =>
            Error.Conflict(
                KeyRevokedCode,
                "A denied or revoked key cannot be reinstated.");

        public static Error PrivateMaterialForbidden =>
            Error.Validation(
                PrivateMaterialForbiddenCode,
                "Key metadata records must hold key identifiers only, never private material.");

        public static Error CredentialNotFound =>
            Error.NotFound(
                CredentialNotFoundCode,
                "The requested service credential was not found in secret storage.");

        public static Error CredentialScopeRequired =>
            Error.Validation(
                CredentialScopeRequiredCode,
                "A non-empty client or product scope is required for a service credential.");
    }
}
