using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Sankrav.Identity.Application.Publishing;

public sealed record ServerVerdict(Guid OperationId, string Action, string Evidence, string[] PublicAddresses, string[] ApprovedAddresses)
{
    // One canonical comma-separated set per origin for multi-host requests, in reviewed order.
    public string[] OriginIps { get; init; } = [];

    public bool Valid() =>
        OperationId != Guid.Empty && Action is "approve" or "reject"
        && Evidence.Length is >= 4 and <= 120 && Evidence.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')
        && OriginIps.Length <= 12 && OriginIps.All(ips => ips != null && Addresses(ips.Split(',')))
        && (Action == "approve" ? Addresses(PublicAddresses) && Addresses(ApprovedAddresses)
            : OriginIps.Length == 0 && PublicAddresses.Length == 0 && ApprovedAddresses.Length == 0);

    private static bool Addresses(string[] values) => values.Length is >= 1 and <= 32
        && values.All(ip => ip is { Length: >= 7 and <= 15 } && ip.All(c => char.IsAsciiDigit(c) || c == '.'));

    public string Intent(Guid request)
    {
        string[] fields = ["server-review", request.ToString("D"), Action, Evidence,
            string.Join(',', PublicAddresses), string.Join(',', ApprovedAddresses), .. OriginIps];
        var text = string.Concat(fields.Select(f => f.Length.ToString(CultureInfo.InvariantCulture) + ":" + f));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }
}
