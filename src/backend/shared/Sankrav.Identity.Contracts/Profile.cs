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

public record Issuer(
    string Iss,
    string Metadata,
    string Jwks,
    string Algorithm,
    int ClockToleranceSeconds,
    int CacheSeconds,
    string KidPattern);

public record Client(
    string ClientId,
    string Product,
    string Platform,
    string Environment,
    string ClientType,
    string[] RedirectUris,
    string[] LogoutUris,
    string DisplayName,
    string[] Scopes,
    string[] KeyReferences,
    string Owner,
    bool Disabled);

public record IdentityResult(
    string Iss,
    string Aud,
    string Sub,
    string Sid,
    long Iat,
    long Exp,
    string Nonce,
    [property: JsonPropertyName("auth_time")] long AuthTime,
    string[] Amr,
    [property: JsonPropertyName("security_revision")] long SecurityRevision,
    string? Email = null,
    [property: JsonPropertyName("email_verified")] bool? EmailVerified = null,
    [property: JsonPropertyName("phone_number")] string? PhoneNumber = null,
    [property: JsonPropertyName("phone_number_verified")] bool? PhoneNumberVerified = null,
    string? Name = null);

public record Binding(
    string Sub,
    string Sid);

public record StatusRequest(
    Binding[] Items);

public record Status(
    bool Active,
    long? Revision = null,
    long? ExpiresAt = null,
    long? ContactVersion = null);

public record StatusResponse(
    Status[] Items);

public record LifecycleEvent(
    string Id,
    long Position,
    long OccurredAt,
    string Sub,
    string Type,
    int PayloadVersion,
    JsonElement Payload);

public record Delivery(
    string Iss,
    string Aud,
    long Iat,
    long Exp,
    LifecycleEvent[] Events);

public record SnapshotRequest(
    long After,
    int Limit);

public record Change(
    long Position,
    string Sub,
    long Revision,
    bool Active,
    long ContactVersion,
    string? RevokedSid = null);

public record Snapshot(
    Change[] Items,
    long? NextKey = null);

public record Signal(
    string Id,
    string Sub,
    string Type,
    string? CaseId = null,
    string? Status = null);

public record Receipt(
    string Id,
    bool Committed);

public record Logout(
    string Iss,
    string Aud,
    long Iat,
    long Exp,
    string Jti,
    Dictionary<string,
    JsonElement> Events,
    string? Sub = null,
    string? Sid = null);

public record Problem(
    string Code,
    string TraceId);

public record Proof(
    string Sub,
    string Sid,
    string Operation,
    string Method,
    long AuthTime,
    long Revision,
    long ExpiresAt);

[JsonSourceGenerationOptions(
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true,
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
