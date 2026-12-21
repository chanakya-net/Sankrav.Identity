using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Domain.ValueObjects;

public sealed record ServiceCredentialDescriptor(
    ServiceCredentialPurpose Purpose,
    string Scope,
    string SecretName)
{
    public static ErrorOr<ServiceCredentialDescriptor> Create(
        ServiceCredentialPurpose purpose,
        string scope)
    {
        if (string.IsNullOrWhiteSpace(scope))
        {
            return Errors.KeyCustody.CredentialScopeRequired;
        }

        var normalizedScope = scope.Trim().ToLowerInvariant();
        if (!Enum.IsDefined(purpose) || normalizedScope.Length > 90
            || normalizedScope.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch != '-'))
        {
            return Errors.KeyCustody.CredentialScopeRequired;
        }

        var purposeSegment = purpose switch
        {
            ServiceCredentialPurpose.CodeRedemption => "code-redemption",
            ServiceCredentialPurpose.EventDelivery => "event-delivery",
            ServiceCredentialPurpose.StatusQuery => "status-query",
            ServiceCredentialPurpose.PlatformAdmin => "platform-admin",
            ServiceCredentialPurpose.TestSink => "test-sink",
            ServiceCredentialPurpose.ProductSignal => "product-signal",
            ServiceCredentialPurpose.ProductInvitation => "product-invitation",
            _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
        };

        return new ServiceCredentialDescriptor(
            purpose,
            normalizedScope,
            $"identity--{purposeSegment}--{normalizedScope}");
    }
}
