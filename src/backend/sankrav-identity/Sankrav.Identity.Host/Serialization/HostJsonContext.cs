using System.Text.Json.Serialization;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Host.Controllers;

namespace Sankrav.Identity.Host.Serialization;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(UpdateClientDisabledRequest))]
[JsonSerializable(typeof(DenyKeyRequest))]
[JsonSerializable(typeof(ClientRegistrationSummary))]
[JsonSerializable(typeof(List<ClientRegistrationSummary>))]
[JsonSerializable(typeof(IReadOnlyList<ClientRegistrationSummary>))]
[JsonSerializable(typeof(SigningKeySummary))]
[JsonSerializable(typeof(List<SigningKeySummary>))]
[JsonSerializable(typeof(IReadOnlyList<SigningKeySummary>))]
[JsonSerializable(typeof(ReplayEventsRequest))]
[JsonSerializable(typeof(UpdateDeliveryControlRequest))]
[JsonSerializable(typeof(RegisterEventKeyRequest))]
[JsonSerializable(typeof(AccountTransitionRequest))]
[JsonSerializable(typeof(DeletionReviewRequest))]
[JsonSerializable(typeof(WithdrawContactRequest))]
[JsonSerializable(typeof(ReplayResult))]
[JsonSerializable(typeof(DeliveryControlRecord))]
[JsonSerializable(typeof(IReadOnlyList<DeliveryControlRecord>))]
[JsonSerializable(typeof(EventKeyRecord))]
[JsonSerializable(typeof(IReadOnlyList<EventKeyRecord>))]
[JsonSerializable(typeof(AccountLifecycleOutcome))]
public partial class HostJsonContext : JsonSerializerContext;
