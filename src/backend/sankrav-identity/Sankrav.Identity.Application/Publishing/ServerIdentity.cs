using System.Text.RegularExpressions;

namespace Sankrav.Identity.Application.Publishing;

public sealed partial record ServerIdentity(
    string Workload, string Owner, string PublicOrigin, string ReceiverOrigin, string Certificate)
{
    public string AdditionalOrigins { get; init; } = "";
    public string[] Origins() => AdditionalOrigins == "" ? [PublicOrigin] : [PublicOrigin, .. AdditionalOrigins.Split('\n')];

    [GeneratedRegex("^[a-z0-9][a-z0-9.-]{1,89}\\z")]
    private static partial Regex NamePattern();

    [GeneratedRegex("^[a-zA-Z0-9 ._-]{2,90}\\z")]
    private static partial Regex OwnerPattern();

    [GeneratedRegex("^[0-9A-F]{64}\\z")]
    private static partial Regex PinPattern();

    public string? Problem(string zone)
    {
        ArgumentNullException.ThrowIfNull(zone);
        if (!NamePattern().IsMatch(Workload))
        {
            return "workload";
        }
        if (!OwnerPattern().IsMatch(Owner) || Owner != Owner.Trim())
        {
            return "owner";
        }
        if (!Origin(PublicOrigin, zone))
        {
            return "publicOrigin";
        }
        var origins = Origins();
        if (origins.Length > 12 || origins.Distinct(StringComparer.Ordinal).Count() != origins.Length
            || origins.Skip(1).Any(value => !Origin(value, zone)))
        {
            return "extraOrigins";
        }
        if (!Origin(ReceiverOrigin, zone) || origins.Contains(ReceiverOrigin, StringComparer.Ordinal))
        {
            return "receiverOrigin";
        }
        return PinPattern().IsMatch(Certificate) ? null : "certificate";
    }

    private static bool Origin(string value, string zone) =>
        zone.Length > 2 && value.Length <= 261 && Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && uri.HostNameType == UriHostNameType.Dns && value == "https://" + uri.IdnHost
        && uri.Host.EndsWith("." + zone, StringComparison.Ordinal)
        && uri.Host.Split('.').All(label => label.Length is > 0 and <= 63 && label[0] != '-' && label[^1] != '-'
            && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
}
