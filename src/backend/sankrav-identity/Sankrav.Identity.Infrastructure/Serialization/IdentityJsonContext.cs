using System.Text.Json.Serialization;
using Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Infrastructure.PublicErrors;

namespace Sankrav.Identity.Infrastructure.Serialization;

public sealed record LivenessPayload(string Status, string Component, DateTimeOffset CheckedAtUtc);

public sealed record PublicReadinessPayload(string Status, string Component);

public sealed record DeliveryMessagePayload(
    Guid Id,
    string Channel,
    string Recipient,
    string Subject,
    string Body,
    string Status,
    int AttemptCount,
    string CorrelationId,
    DateTimeOffset CreatedAtUtc);

public sealed record SmsWebhookPayload(string Recipient, string Body, string CorrelationId);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(LivenessPayload))]
[JsonSerializable(typeof(PublicReadinessPayload))]
[JsonSerializable(typeof(ReadinessSnapshot))]
[JsonSerializable(typeof(PublicError))]
[JsonSerializable(typeof(FeatureSwitchDto))]
[JsonSerializable(typeof(IReadOnlyList<FeatureSwitchDto>))]
[JsonSerializable(typeof(DeliveryMessagePayload))]
[JsonSerializable(typeof(IReadOnlyList<DeliveryMessagePayload>))]
[JsonSerializable(typeof(SmsWebhookPayload))]
public partial class IdentityJsonContext : JsonSerializerContext;
