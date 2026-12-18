using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Domain.ValueObjects;

public sealed record IssuerUri(Uri Value)
{
    public static ErrorOr<IssuerUri> Create(string? rawUri)
    {
        if (string.IsNullOrWhiteSpace(rawUri)
            || !Uri.TryCreate(rawUri.Trim(), UriKind.Absolute, out var parsed)
            || !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(parsed.Query)
            || !string.IsNullOrEmpty(parsed.Fragment))
        {
            return Errors.Platform.InvalidIssuerUri;
        }

        var normalized = parsed.AbsoluteUri.TrimEnd('/');
        return new IssuerUri(new Uri(normalized, UriKind.Absolute));
    }
}

public sealed record ReadinessSnapshot
{
    public required bool IsReady { get; init; }
    public required string Component { get; init; }
    public required bool DatabaseHealthy { get; init; }
    public required bool SchemaMatched { get; init; }
    public required bool SecretStoreHealthy { get; init; }
    public required bool KeyRingHealthy { get; init; }
    public required bool SigningKeysHealthy { get; init; }
    public DateTimeOffset CheckedAtUtc { get; init; }
}
