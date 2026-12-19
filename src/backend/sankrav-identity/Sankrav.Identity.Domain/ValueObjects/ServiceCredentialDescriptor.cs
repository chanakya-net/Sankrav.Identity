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
        var purposeSegment = purpose switch
        {
            ServiceCredentialPurpose.CodeRedemption => "code-redemption",
            ServiceCredentialPurpose.EventDelivery => "event-delivery",
            ServiceCredentialPurpose.StatusQuery => "status-query",
            ServiceCredentialPurpose.PlatformAdmin => "platform-admin",
            ServiceCredentialPurpose.TestSink => "test-sink",
            _ => "unknown",
        };

        return new ServiceCredentialDescriptor(
            purpose,
            normalizedScope,
            $"identity--{purposeSegment}--{normalizedScope}");
    }
}
