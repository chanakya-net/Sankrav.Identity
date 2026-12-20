using System.Text.Json.Serialization;

namespace Sankrav.Identity.Contracts;

public sealed record ApplicationReceipt(
    [property: JsonPropertyName("receiptId"), JsonRequired] Guid ReceiptId,
    [property: JsonPropertyName("eventId"), JsonRequired] Guid EventId,
    [property: JsonPropertyName("position"), JsonRequired] long Position,
    [property: JsonPropertyName("appliedAt"), JsonRequired] DateTimeOffset AppliedAt,
    [property: JsonPropertyName("outcome"), JsonRequired] string Outcome);
