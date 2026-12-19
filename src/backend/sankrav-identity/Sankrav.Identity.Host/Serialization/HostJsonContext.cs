using System.Text.Json.Serialization;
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
public partial class HostJsonContext : JsonSerializerContext;
