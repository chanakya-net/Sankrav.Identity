using System.Buffers;
using System.Text;
using System.Text.Json;
using ErrorOr;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Application.Events;

public static class LifecycleEventTypes
{
    public const string ProfileChanged = "ProfileChanged";
    public const string ContactChanged = "ContactChanged";
    public const string VerificationWithdrawn = "VerificationWithdrawn";
    public const string SessionRevoked = "SessionRevoked";
    public const string SecurityRevisionChanged = "SecurityRevisionChanged";
    public const string AccountDisabled = "AccountDisabled";
    public const string AccountEnabled = "AccountEnabled";
    public const string DeletionReviewRequested = "DeletionReviewRequested";
    public const string AccountClosed = "AccountClosed";

    public const short RevocationPriority = 1;
    public const short StandardPriority = 10;

    public static short GetPriority(string eventType) =>
        eventType is SessionRevoked or SecurityRevisionChanged or AccountDisabled or AccountClosed
            ? RevocationPriority
            : StandardPriority;

    public static bool IsRevocationEvent(string eventType) =>
        GetPriority(eventType) == RevocationPriority;
}

public static class SignalTypes
{
    public const string LinkEstablished = "LinkEstablished";
    public const string ProtectedBusinessHistoryEstablished = "ProtectedBusinessHistoryEstablished";
    public const string ReviewStatus = "ReviewStatus";
    public const string ApplicationDisconnect = "ApplicationDisconnect";
}

public static class DeliveryControlScopes
{
    public const string ProductEvents = "product_events";
    public const string ClientLogout = "client_logout";
}

public sealed record BuiltEventPayload(string EventType, string PayloadJson, short Priority);

public static class EventPayloadBuilder
{
    public static ErrorOr<BuiltEventPayload> ProfileChanged(long profileVersion) =>
        profileVersion < 1
            ? Errors.Events.InvalidRequest
            : BuildNumberPayload(LifecycleEventTypes.ProfileChanged, "profileVersion", profileVersion);

    public static ErrorOr<BuiltEventPayload> ContactChanged(long contactVersion) =>
        contactVersion < 1
            ? Errors.Events.InvalidRequest
            : BuildNumberPayload(LifecycleEventTypes.ContactChanged, "contactVersion", contactVersion);

    public static ErrorOr<BuiltEventPayload> VerificationWithdrawn(long contactVersion) =>
        contactVersion < 1
            ? Errors.Events.InvalidRequest
            : BuildNumberPayload(LifecycleEventTypes.VerificationWithdrawn, "contactVersion", contactVersion);

    public static ErrorOr<BuiltEventPayload> SessionRevoked(string sessionId) =>
        BuildStringPayload(LifecycleEventTypes.SessionRevoked, "sid", sessionId);

    public static ErrorOr<BuiltEventPayload> SecurityRevisionChanged(long revision) =>
        revision < 1
            ? Errors.Events.InvalidRequest
            : BuildNumberPayload(LifecycleEventTypes.SecurityRevisionChanged, "revision", revision);

    public static ErrorOr<BuiltEventPayload> AccountDisabled(long revision) =>
        revision < 1
            ? Errors.Events.InvalidRequest
            : BuildNumberPayload(LifecycleEventTypes.AccountDisabled, "revision", revision);

    public static ErrorOr<BuiltEventPayload> AccountEnabled(long revision) =>
        revision < 1
            ? Errors.Events.InvalidRequest
            : BuildNumberPayload(LifecycleEventTypes.AccountEnabled, "revision", revision);

    public static ErrorOr<BuiltEventPayload> DeletionReviewRequested(string caseId) =>
        BuildStringPayload(LifecycleEventTypes.DeletionReviewRequested, "caseId", caseId);

    public static ErrorOr<BuiltEventPayload> AccountClosed(long revision) =>
        revision < 1
            ? Errors.Events.InvalidRequest
            : BuildNumberPayload(LifecycleEventTypes.AccountClosed, "revision", revision);

    private static ErrorOr<BuiltEventPayload> BuildNumberPayload(string eventType, string property, long value)
    {
        var buffer = new ArrayBufferWriter<byte>(64);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber(property, value);
            writer.WriteEndObject();
        }

        return FinalizePayload(eventType, buffer.WrittenSpan);
    }

    private static ErrorOr<BuiltEventPayload> BuildStringPayload(string eventType, string property, string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128)
        {
            return Errors.Events.InvalidRequest;
        }

        var buffer = new ArrayBufferWriter<byte>(192);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString(property, value);
            writer.WriteEndObject();
        }

        return FinalizePayload(eventType, buffer.WrittenSpan);
    }

    private static ErrorOr<BuiltEventPayload> FinalizePayload(string eventType, ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > Profile.PayloadBytes)
        {
            return Errors.Events.PayloadTooLarge;
        }

        var json = Encoding.UTF8.GetString(utf8);
        return new BuiltEventPayload(eventType, json, LifecycleEventTypes.GetPriority(eventType));
    }
}

public static class RetryBackoffPolicy
{
    public static TimeSpan ComputeDelay(
        int attemptNumber,
        int initialSeconds,
        int maximumSeconds,
        double jitterUnitSample)
    {
        var safeAttempt = Math.Max(1, attemptNumber);
        var safeInitial = Math.Max(1, initialSeconds);
        var safeMax = Math.Max(safeInitial, maximumSeconds);
        var exponent = Math.Min(safeAttempt - 1, 12);
        var baseSeconds = Math.Min((double)safeMax, safeInitial * (1L << exponent));
        var clampedSample = Math.Clamp(jitterUnitSample, 0.0, 1.0);
        var jitterFactor = 0.75 + (clampedSample * 0.5);
        var delaySeconds = Math.Clamp(baseSeconds * jitterFactor, safeInitial * 0.75, safeMax);
        return TimeSpan.FromSeconds(delaySeconds);
    }
}
