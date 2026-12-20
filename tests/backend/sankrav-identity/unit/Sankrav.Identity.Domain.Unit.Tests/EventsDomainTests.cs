using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.ValueObjects;

namespace Sankrav.Identity.Domain.Unit.Tests;

public sealed class EventsDomainTests
{
    [Fact]
    public void EventsErrorCatalogue_DefinesDistinctNonEmptyErrors()
    {
        var all = new[]
        {
            Errors.Events.BatchLimitExceeded,
            Errors.Events.InvalidRequest,
            Errors.Events.SignalNotLinked,
            Errors.Events.SignalConflict,
            Errors.Events.SignalInvalid,
            Errors.Events.SessionNotBound,
            Errors.Events.SigningKeyUnavailable,
            Errors.Events.PayloadTooLarge,
            Errors.Events.ServiceUnavailable,
            Errors.Events.AccountTransitionInvalid,
            Errors.Events.DeliveryControlInvalid,
            Errors.Events.ReplayRangeInvalid,
        };

        Assert.Equal(all.Length, all.Select(e => e.Code).Distinct(StringComparer.Ordinal).Count());
        foreach (var err in all)
        {
            Assert.StartsWith("Events.", err.Code, StringComparison.Ordinal);
            Assert.False(string.IsNullOrWhiteSpace(err.Description));
        }
    }

    [Fact]
    public void ServiceCredentialDescriptor_SupportsProductSignalPurpose()
    {
        var result = ServiceCredentialDescriptor.Create(ServiceCredentialPurpose.ProductSignal, "Retail");
        Assert.False(result.IsError);
        Assert.Equal("identity--product-signal--retail", result.Value.SecretName);
        Assert.Equal("retail", result.Value.Scope);
        Assert.Equal(ServiceCredentialPurpose.ProductSignal, result.Value.Purpose);
    }
}
