using System.Text.Json;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Application.Unit.Tests;

public sealed class EventsApplicationTests
{
    [Fact]
    public void EventPayloadBuilder_BuildsAllNineContractEventPayloadsWithExactSchemasAndPriorities()
    {
        var cases = new (string ExpectedType, short ExpectedPriority, string ExpectedJson, ErrorOr.ErrorOr<BuiltEventPayload> Built)[]
        {
            (LifecycleEventTypes.ProfileChanged, 10, "{\"profileVersion\":4}", EventPayloadBuilder.ProfileChanged(4)),
            (LifecycleEventTypes.ContactChanged, 10, "{\"contactVersion\":2}", EventPayloadBuilder.ContactChanged(2)),
            (LifecycleEventTypes.VerificationWithdrawn, 10, "{\"contactVersion\":3}", EventPayloadBuilder.VerificationWithdrawn(3)),
            (LifecycleEventTypes.SessionRevoked, 1, "{\"sid\":\"session-1\"}", EventPayloadBuilder.SessionRevoked("session-1")),
            (LifecycleEventTypes.SecurityRevisionChanged, 1, "{\"revision\":3}", EventPayloadBuilder.SecurityRevisionChanged(3)),
            (LifecycleEventTypes.AccountDisabled, 1, "{\"revision\":5}", EventPayloadBuilder.AccountDisabled(5)),
            (LifecycleEventTypes.AccountEnabled, 10, "{\"revision\":6}", EventPayloadBuilder.AccountEnabled(6)),
            (
                LifecycleEventTypes.DeletionReviewRequested,
                10,
                "{\"caseId\":\"case-1\"}",
                EventPayloadBuilder.DeletionReviewRequested("case-1")),
            (LifecycleEventTypes.AccountClosed, 1, "{\"revision\":7}", EventPayloadBuilder.AccountClosed(7)),
        };

        foreach (var (expectedType, expectedPriority, expectedJson, built) in cases)
        {
            Assert.False(built.IsError);
            Assert.Equal(expectedType, built.Value.EventType);
            Assert.Equal(expectedPriority, built.Value.Priority);
            Assert.Equal(expectedJson, built.Value.PayloadJson);
            using var doc = JsonDocument.Parse(built.Value.PayloadJson);
            Assert.True(Profile.Fits(doc.RootElement));
            Assert.Equal(expectedPriority == LifecycleEventTypes.RevocationPriority, LifecycleEventTypes.IsRevocationEvent(expectedType));
        }
    }

    [Fact]
    public void EventPayloadBuilder_RejectsInvalidVersionsAndOversizedIdentifiers()
    {
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.ProfileChanged(0).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.ContactChanged(0).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.VerificationWithdrawn(0).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.SecurityRevisionChanged(0).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.AccountDisabled(0).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.AccountEnabled(0).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.AccountClosed(0).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.SessionRevoked("").FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.SessionRevoked(new string('a', 129)).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventPayloadBuilder.DeletionReviewRequested(" ").FirstError);
    }

    [Fact]
    public void RetryBackoffPolicy_ScalesExponentiallyWithJitterAndCapsAtMaximum()
    {
        var min1 = RetryBackoffPolicy.ComputeDelay(1, 1, 300, 0.0);
        var max1 = RetryBackoffPolicy.ComputeDelay(1, 1, 300, 1.0);
        Assert.Equal(TimeSpan.FromSeconds(0.75), min1);
        Assert.Equal(TimeSpan.FromSeconds(1.25), max1);

        var mid4 = RetryBackoffPolicy.ComputeDelay(4, 1, 300, 0.5);
        Assert.Equal(TimeSpan.FromSeconds(8.0), mid4);

        var capped = RetryBackoffPolicy.ComputeDelay(20, 1, 300, 1.0);
        Assert.Equal(TimeSpan.FromSeconds(300.0), capped);
    }

    [Fact]
    public void SessionsEventsOptions_ComputesTombstoneRetentionBeyondLongestRefresh()
    {
        var opts = new SessionsEventsOptions { LongestProductRefreshDays = 30, TombstoneBufferDays = 7 };
        Assert.Equal(TimeSpan.FromDays(37), opts.TombstoneRetention);
    }
}
