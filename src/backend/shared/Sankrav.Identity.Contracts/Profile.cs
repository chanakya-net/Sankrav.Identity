using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sankrav.Identity.Contracts;

public static class Profile
{
    public const int Version = 1;
    public const int StatusLimit = 200;
    public const int DeliveryLimit = 100;
    public const int PageLimit = 500;
    public const int PayloadBytes = 4096;
    public const string LogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

    public static bool Fits(JsonElement payload) =>
        Encoding.UTF8.GetByteCount(payload.GetRawText()) <= PayloadBytes;
}

public sealed record Issuer
{
    public required string Iss { get; init; }
    public required string Metadata { get; init; }
    public required string Jwks { get; init; }
    public required string Algorithm { get; init; }
    public int ClockToleranceSeconds { get; init; }
    public int CacheSeconds { get; init; }
    public required string KidPattern { get; init; }
}

public sealed record Client
{
    public required string ClientId { get; init; }
    public required string Product { get; init; }
    public required string Platform { get; init; }
    public required string Environment { get; init; }
    public required string ClientType { get; init; }
    public required IReadOnlyList<string> RedirectUris { get; init; }
    public required IReadOnlyList<string> LogoutUris { get; init; }
    public required string DisplayName { get; init; }
    public required IReadOnlyList<string> Scopes { get; init; }
    public required IReadOnlyList<string> KeyReferences { get; init; }
    public required string Owner { get; init; }
    public bool Disabled { get; init; }
}

public sealed record IdentityResult
{
    public required string Iss { get; init; }
    public required string Aud { get; init; }
    public required string Sub { get; init; }
    public required string Sid { get; init; }
    public long Iat { get; init; }
    public long Exp { get; init; }
    public required string Nonce { get; init; }

    [JsonPropertyName("auth_time")]
    public long AuthTime { get; init; }

    public required IReadOnlyList<string> Amr { get; init; }

    [JsonPropertyName("security_revision")]
    public long SecurityRevision { get; init; }

    public string? Email { get; init; }

    [JsonPropertyName("email_verified")]
    public bool? EmailVerified { get; init; }

    [JsonPropertyName("phone_number")]
    public string? PhoneNumber { get; init; }

    [JsonPropertyName("phone_number_verified")]
    public bool? PhoneNumberVerified { get; init; }

    public string? Name { get; init; }
}

public sealed record Binding(string Sub, string Sid);

public sealed record StatusRequest(IReadOnlyList<Binding> Items);

public sealed record Status(
    bool Active,
    long? Revision = null,
    long? ExpiresAt = null,
    long? ContactVersion = null);

public sealed record StatusResponse(IReadOnlyList<Status> Items);

public sealed record LifecycleEvent
{
    public required string Id { get; init; }
    public long Position { get; init; }
    public long OccurredAt { get; init; }
    public required string Sub { get; init; }
    public required string Type { get; init; }
    public int PayloadVersion { get; init; }
    public JsonElement Payload { get; init; }
}

public sealed record Delivery(
    string Iss,
    string Aud,
    long Iat,
    long Exp,
    IReadOnlyList<LifecycleEvent> Events);

public sealed record SnapshotRequest(long After, int Limit);

public sealed record Change(
    long Position,
    string Sub,
    long Revision,
    bool Active,
    long ContactVersion,
    string? RevokedSid = null);

public sealed record Snapshot(IReadOnlyList<Change> Items, long? NextKey);

public sealed record Signal(
    string Id,
    string Sub,
    string Type,
    string? CaseId = null,
    string? Status = null);

public sealed record Receipt(string Id, bool Committed);

public sealed record Logout
{
    public required string Iss { get; init; }
    public required string Aud { get; init; }
    public long Iat { get; init; }
    public long Exp { get; init; }
    public required string Jti { get; init; }
    public required IReadOnlyDictionary<string, JsonElement> Events { get; init; }
    public string? Sub { get; init; }
    public string? Sid { get; init; }
}

public sealed record Problem(string Code, string TraceId);

public sealed record Proof
{
    public required string Sub { get; init; }
    public required string Sid { get; init; }
    public required string Operation { get; init; }
    public required string Method { get; init; }
    public long AuthTime { get; init; }
    public long Revision { get; init; }
    public long ExpiresAt { get; init; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(Issuer))]
[JsonSerializable(typeof(Client))]
[JsonSerializable(typeof(IdentityResult))]
[JsonSerializable(typeof(StatusRequest))]
[JsonSerializable(typeof(StatusResponse))]
[JsonSerializable(typeof(Delivery))]
[JsonSerializable(typeof(SnapshotRequest))]
[JsonSerializable(typeof(Snapshot))]
[JsonSerializable(typeof(Signal))]
[JsonSerializable(typeof(Receipt))]
[JsonSerializable(typeof(Logout))]
[JsonSerializable(typeof(Problem))]
[JsonSerializable(typeof(Proof))]
public partial class ContractJson : JsonSerializerContext;
