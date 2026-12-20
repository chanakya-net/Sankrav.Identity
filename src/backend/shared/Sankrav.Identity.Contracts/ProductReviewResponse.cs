using System.Text.Json.Serialization;

namespace Sankrav.Identity.Contracts;

public sealed record ProductReviewResponse(
    [property: JsonPropertyName("id"), JsonRequired] string Id,
    [property: JsonPropertyName("sub"), JsonRequired] string Sub,
    [property: JsonPropertyName("caseId"), JsonRequired] string CaseId,
    [property: JsonPropertyName("status"), JsonRequired] string Status,
    [property: JsonPropertyName("revision"), JsonRequired] long Revision);
