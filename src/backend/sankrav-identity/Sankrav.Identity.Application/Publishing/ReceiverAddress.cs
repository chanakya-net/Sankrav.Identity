using System.Net;
using System.Net.Sockets;

namespace Sankrav.Identity.Application.Publishing;

/// <summary>Decides which network addresses may receive a product's events and sign-out notices.</summary>
public static class ReceiverAddress
{
    private static readonly IPNetwork[] PrivateRanges =
    [
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
    ];

    // Addresses that never belong to a product server on the internet, including Azure's own platform address.
    private static readonly IPNetwork[] ReservedRanges =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("168.63.129.16/32"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("192.0.0.0/24"),
        IPNetwork.Parse("192.0.2.0/24"),
        IPNetwork.Parse("192.88.99.0/24"),
        IPNetwork.Parse("198.18.0.0/15"),
        IPNetwork.Parse("198.51.100.0/24"),
        IPNetwork.Parse("203.0.113.0/24"),
        IPNetwork.Parse("224.0.0.0/3"),
    ];

    /// <param name="address">The address to check.</param>
    /// <param name="allowPublic">True only where products have no private network, such as Azure Dev.</param>
    public static bool IsAllowed(IPAddress address, bool allowPublic)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return address.IsIPv6UniqueLocal;
        }
        return PrivateRanges.Any(range => range.Contains(address))
            || (allowPublic && !ReservedRanges.Any(range => range.Contains(address)));
    }
}
