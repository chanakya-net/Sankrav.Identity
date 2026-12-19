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
    [property: JsonRequired] int ClockToleranceSeconds,
    [property: JsonRequired] int CacheSeconds,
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
    [property: JsonRequired] bool Disabled);

public record IdentityResult(
    string Iss,
    string Aud,
    string Sub,
    string Sid,
    [property: JsonRequired] long Iat,
    [property: JsonRequired] long Exp,
    string Nonce,
    [property: JsonPropertyName("auth_time"), JsonRequired] long AuthTime,
    string[] Amr,
    [property: JsonPropertyName("security_revision"), JsonRequired] long SecurityRevision,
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
    [property: JsonRequired] bool Active,
    long? Revision = null,
    long? ExpiresAt = null,
    long? ContactVersion = null);

public record StatusResponse(
    Status[] Items);

public record LifecycleEvent(
    string Id,
    [property: JsonRequired] long Position,
    [property: JsonRequired] long OccurredAt,
    string Sub,
    string Type,
    [property: JsonRequired] int PayloadVersion,
    [property: JsonRequired] JsonElement Payload);

public record Delivery(
    string Iss,
    string Aud,
    [property: JsonRequired] long Iat,
    [property: JsonRequired] long Exp,
    LifecycleEvent[] Events);

public record SnapshotRequest(
    [property: JsonRequired] long After,
    [property: JsonRequired] int Limit);

public record Change(
    [property: JsonRequired] long Position,
    string Sub,
    [property: JsonRequired] long Revision,
    [property: JsonRequired] bool Active,
    [property: JsonRequired] long ContactVersion,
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
    [property: JsonRequired] bool Committed);

public record Logout(
    string Iss,
    string Aud,
    [property: JsonRequired] long Iat,
    [property: JsonRequired] long Exp,
    string Jti,
    Dictionary<string, JsonElement> Events,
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
    [property: JsonRequired] long AuthTime,
    [property: JsonRequired] long Revision,
    [property: JsonRequired] long ExpiresAt);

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
