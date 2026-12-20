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
    [property: JsonRequired] string Iss,
    [property: JsonRequired] string Metadata,
    [property: JsonRequired] string Jwks,
    [property: JsonRequired] string Algorithm,
    [property: JsonRequired] int ClockToleranceSeconds,
    [property: JsonRequired] int CacheSeconds,
    [property: JsonRequired] string KidPattern);

public record Client(
    [property: JsonRequired] string ClientId,
    [property: JsonRequired] string Product,
    [property: JsonRequired] string Platform,
    [property: JsonRequired] string Environment,
    [property: JsonRequired] string ClientType,
    [property: JsonRequired] string[] RedirectUris,
    [property: JsonRequired] string[] LogoutUris,
    [property: JsonRequired] string DisplayName,
    [property: JsonRequired] string[] Scopes,
    [property: JsonRequired] string[] KeyReferences,
    [property: JsonRequired] string Owner,
    [property: JsonRequired] bool Disabled);

public record IdentityResult(
    [property: JsonRequired] string Iss,
    [property: JsonRequired] string Aud,
    [property: JsonRequired] string Sub,
    [property: JsonRequired] string Sid,
    [property: JsonRequired] long Iat,
    [property: JsonRequired] long Exp,
    [property: JsonRequired] string Nonce,
    [property: JsonPropertyName("auth_time"), JsonRequired] long AuthTime,
    [property: JsonRequired] string[] Amr,
    [property: JsonPropertyName("security_revision"), JsonRequired] long SecurityRevision,
    string? Email = null,
    [property: JsonPropertyName("email_verified")] bool? EmailVerified = null,
    [property: JsonPropertyName("phone_number")] string? PhoneNumber = null,
    [property: JsonPropertyName("phone_number_verified")] bool? PhoneNumberVerified = null,
    string? Name = null);

public record Binding(
    [property: JsonRequired] string Sub,
    [property: JsonRequired] string Sid);

public record StatusRequest(
    [property: JsonRequired] Binding[] Items);

public record Status(
    [property: JsonRequired] bool Active,
    long? Revision = null,
    long? ExpiresAt = null,
    long? ContactVersion = null);

public record StatusResponse(
    [property: JsonRequired] Status[] Items);

public record LifecycleEvent(
    [property: JsonRequired] string Id,
    [property: JsonRequired] long Position,
    [property: JsonRequired] long OccurredAt,
    [property: JsonRequired] string Sub,
    [property: JsonRequired] string Type,
    [property: JsonRequired] int PayloadVersion,
    [property: JsonRequired] JsonElement Payload);

public record Delivery(
    [property: JsonRequired] string Iss,
    [property: JsonRequired] string Aud,
    [property: JsonRequired] long Iat,
    [property: JsonRequired] long Exp,
    [property: JsonRequired] LifecycleEvent[] Events);

public record SnapshotRequest(
    [property: JsonRequired] long After,
    [property: JsonRequired] int Limit);

public record Change(
    [property: JsonRequired] long Position,
    [property: JsonRequired] string Sub,
    [property: JsonRequired] long Revision,
    [property: JsonRequired] bool Active,
    [property: JsonRequired] long ContactVersion,
    string? RevokedSid = null);

public record Snapshot(
    [property: JsonRequired] Change[] Items,
    long? NextKey = null);

public record Signal(
    [property: JsonRequired] string Id,
    [property: JsonRequired] string Sub,
    [property: JsonRequired] string Type,
    string? CaseId = null,
    string? Status = null);

public record Receipt(
    [property: JsonRequired] string Id,
    [property: JsonRequired] bool Committed);

public record Logout(
    [property: JsonRequired] string Iss,
    [property: JsonRequired] string Aud,
    [property: JsonRequired] long Iat,
    [property: JsonRequired] long Exp,
    [property: JsonRequired] string Jti,
    [property: JsonRequired] Dictionary<string, JsonElement> Events,
    string? Sub = null,
    string? Sid = null);

public record Problem(
    [property: JsonRequired] string Code,
    [property: JsonRequired] string TraceId);

public record Proof(
    [property: JsonRequired] string Sub,
    [property: JsonRequired] string Sid,
    [property: JsonRequired] string Operation,
    [property: JsonRequired] string Method,
    [property: JsonRequired] long AuthTime,
    [property: JsonRequired] long Revision,
    [property: JsonRequired] long ExpiresAt);

[JsonSourceGenerationOptions(
    AllowDuplicateProperties = false,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(RegisterInvitation))]
[JsonSerializable(typeof(InvitationLookup))]
[JsonSerializable(typeof(InvitationStatus))]
[JsonSerializable(typeof(InvitationHandoff))]
[JsonSerializable(typeof(ResolveInvitation))]
[JsonSerializable(typeof(InvitationEvidence))]
[JsonSerializable(typeof(Issuer))]
[JsonSerializable(typeof(Client))]
[JsonSerializable(typeof(IdentityResult))]
[JsonSerializable(typeof(StatusRequest))]
[JsonSerializable(typeof(StatusResponse))]
[JsonSerializable(typeof(Delivery))]
[JsonSerializable(typeof(EventAcknowledgement))]
[JsonSerializable(typeof(ApplicationReceipt))]
[JsonSerializable(typeof(ProductReviewResponse))]
[JsonSerializable(typeof(RevisionPayload))]
[JsonSerializable(typeof(ContactVersionPayload))]
[JsonSerializable(typeof(ProfileVersionPayload))]
[JsonSerializable(typeof(SessionRevokedPayload))]
[JsonSerializable(typeof(DeletionReviewPayload))]
[JsonSerializable(typeof(SnapshotRequest))]
[JsonSerializable(typeof(Snapshot))]
[JsonSerializable(typeof(Signal))]
[JsonSerializable(typeof(Receipt))]
[JsonSerializable(typeof(Logout))]
[JsonSerializable(typeof(Problem))]
[JsonSerializable(typeof(Proof))]
public partial class ContractJson : JsonSerializerContext;
