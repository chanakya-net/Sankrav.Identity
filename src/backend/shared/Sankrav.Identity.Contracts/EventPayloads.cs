using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sankrav.Identity.Contracts;

public sealed record EventAcknowledgement([property: JsonPropertyName("acknowledgedIds"), JsonRequired] string[] AcknowledgedIds);
public sealed record RevisionPayload([property: JsonRequired] long Revision);
public sealed record ContactVersionPayload([property: JsonRequired] long ContactVersion);
public sealed record ProfileVersionPayload([property: JsonRequired] long ProfileVersion);
public sealed record SessionRevokedPayload([property: JsonRequired] string Sid);
public sealed record DeletionReviewPayload([property: JsonRequired] string CaseId);

public static class EventPayloads
{
    public static object Read(LifecycleEvent item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.PayloadVersion != Profile.Version || item.Payload.ValueKind != JsonValueKind.Object
            || !Profile.Fits(item.Payload) || item.Payload.EnumerateObject().Count() != 1)
        {
            throw new JsonException("Invalid lifecycle event payload.");
        }

        return item.Type switch
        {
            "SecurityRevisionChanged" or "AccountDisabled" or "AccountEnabled" or "AccountClosed" =>
                RequirePositive(item.Payload.Deserialize(ContractJson.Default.RevisionPayload), x => x.Revision),
            "ContactChanged" or "VerificationWithdrawn" =>
                RequirePositive(item.Payload.Deserialize(ContractJson.Default.ContactVersionPayload), x => x.ContactVersion),
            "ProfileChanged" =>
                RequirePositive(item.Payload.Deserialize(ContractJson.Default.ProfileVersionPayload), x => x.ProfileVersion),
            "SessionRevoked" => RequireText(item.Payload.Deserialize(ContractJson.Default.SessionRevokedPayload), x => x.Sid),
            "DeletionReviewRequested" => RequireText(item.Payload.Deserialize(ContractJson.Default.DeletionReviewPayload), x => x.CaseId),
            _ => throw new JsonException("Unknown lifecycle event type."),
        };
    }

    private static T RequirePositive<T>(T? payload, Func<T, long> value) where T : class =>
        payload is not null && value(payload) > 0 ? payload : throw new JsonException("Invalid version.");

    private static T RequireText<T>(T? payload, Func<T, string> value) where T : class =>
        payload is not null && value(payload) is { Length: > 0 and <= 128 }
            ? payload : throw new JsonException("Invalid event reference.");
}
