using ErrorOr;

namespace Sankrav.Identity.Domain.Common.Errors;

public static partial class Errors
{
    public static class Oidc
    {
        public const string ClientNotFoundCode = "Oidc.ClientNotFound";
        public const string ClientDisabledCode = "Oidc.ClientDisabled";
        public const string ClientMetadataInvalidCode = "Oidc.ClientMetadataInvalid";
        public const string InvalidClientTypeCode = "Oidc.InvalidClientType";
        public const string InvalidRedirectUriCode = "Oidc.InvalidRedirectUri";
        public const string WildcardUriForbiddenCode = "Oidc.WildcardUriForbidden";
        public const string ForbiddenClientProductCode = "Oidc.ForbiddenClientProduct";
        public const string ForbiddenClaimAttemptCode = "Oidc.ForbiddenClaimAttempt";
        public const string InvalidProtocolRequestCode = "Oidc.InvalidProtocolRequest";
        public const string InvalidGrantCode = "Oidc.InvalidGrant";
        public const string UnsupportedGrantTypeCode = "Oidc.UnsupportedGrantType";
        public const string InvalidClientCredentialsCode = "Oidc.InvalidClientCredentials";
        public const string InteractionRequiredCode = "Oidc.InteractionRequired";
        public const string ContactRequiredCode = "Oidc.ContactRequired";
        public const string StaleRevisionCode = "Oidc.StaleRevision";
        public const string KeyStateTransitionInvalidCode = "Oidc.KeyStateTransitionInvalid";
        public const string KeyOverlapNotElapsedCode = "Oidc.KeyOverlapNotElapsed";
        public const string KeyRegistryUnavailableCode = "Oidc.KeyRegistryUnavailable";
        public const string ActiveKeyUnreadableRetainPreviousCode = "Oidc.ActiveKeyUnreadableRetainPrevious";

        public static Error ClientNotFound =>
            Error.NotFound(
                ClientNotFoundCode,
                "The requested client registration was not found.");

        public static Error ClientDisabled =>
            Error.Failure(
                ClientDisabledCode,
                "The requested client is temporarily unavailable.");

        public static Error ClientMetadataInvalid =>
            Error.Validation(
                ClientMetadataInvalidCode,
                "Client registration metadata is missing or invalid.");

        public static Error InvalidClientType =>
            Error.Validation(
                InvalidClientTypeCode,
                "Client type must be 'confidential' or 'public' with matching key references.");

        public static Error InvalidRedirectUri =>
            Error.Validation(
                InvalidRedirectUriCode,
                "Redirect and logout URIs must be exact HTTPS URIs without query strings or fragments.");

        public static Error WildcardUriForbidden =>
            Error.Validation(
                WildcardUriForbiddenCode,
                "Wildcard URIs are forbidden in client registrations.");

        public static Error ForbiddenClientProduct =>
            Error.Validation(
                ForbiddenClientProductCode,
                "This product and platform combination is forbidden in the Identity client registry.");

        public static Error ForbiddenClaimAttempt =>
            Error.Validation(
                ForbiddenClaimAttemptCode,
                "Business, role, tenant, membership, subscription, licence, and admin claims are forbidden.");

        public static Error InvalidProtocolRequest =>
            Error.Validation(
                InvalidProtocolRequestCode,
                "The OpenID Connect request parameters are invalid.");

        public static Error InvalidGrant =>
            Error.Validation(
                InvalidGrantCode,
                "The authorization grant is invalid, expired, or already redeemed.");

        public static Error UnsupportedGrantType =>
            Error.Validation(
                UnsupportedGrantTypeCode,
                "Only the authorization_code grant type is supported.");

        public static Error InvalidClientCredentials =>
            Error.Unauthorized(
                InvalidClientCredentialsCode,
                "Client authentication failed.");

        public static Error InteractionRequired =>
            Error.Validation(
                InteractionRequiredCode,
                "Interactive authentication is required.");

        public static Error ContactRequired =>
            Error.Validation(
                ContactRequiredCode,
                "A verified email address is required for this client.");

        public static Error StaleRevision =>
            Error.Conflict(
                StaleRevisionCode,
                "The account security revision has advanced since authentication.");

        public static Error KeyStateTransitionInvalid =>
            Error.Conflict(
                KeyStateTransitionInvalidCode,
                "The requested signing key state transition is not valid.");

        public static Error KeyOverlapNotElapsed =>
            Error.Conflict(
                KeyOverlapNotElapsedCode,
                "The required signing key overlap window has not elapsed yet.");

        public static Error KeyRegistryUnavailable =>
            Error.Failure(
                KeyRegistryUnavailableCode,
                "The signing key registry could not be read.");

        public static Error ActiveKeyUnreadableRetainPrevious =>
            Error.Failure(
                ActiveKeyUnreadableRetainPreviousCode,
                "The newly promoted active signing key could not be loaded; retaining prior non-denied key set.");
    }
}
