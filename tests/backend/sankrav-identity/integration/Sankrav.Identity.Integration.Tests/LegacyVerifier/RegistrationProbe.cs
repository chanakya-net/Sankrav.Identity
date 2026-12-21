using Sankrav.Identity.Application.Publishing;
using System.Net;
using System.Net.Sockets;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Integration.Tests.LegacyVerifier;

internal sealed record RegistrationVerificationManifest(
    string Product, string Environment, string Owner, string[] Destinations, string[] ApprovedAddresses, string[] CodeReferences);

internal static class RegistrationProbe
{
    internal static bool IsApproved(ClientRegistration registration, RegistrationVerificationManifest manifest)
    {
        if (registration.Product != manifest.Product || registration.Environment != manifest.Environment
            || registration.Owner != manifest.Owner || registration.EventEndpointUri is null
            || registration.BackchannelLogoutUri is null || manifest.Destinations is not { Length: > 0 and <= 30 }
            || manifest.ApprovedAddresses is not { Length: > 0 and <= 64 } || manifest.CodeReferences is null)
        {
            return false;
        }
        return Destinations(registration).All(endpoint => manifest.Destinations.Contains(endpoint, StringComparer.Ordinal)
                && Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)
                && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 && !IPAddress.TryParse(uri.Host, out _))
            && registration.KeyReferences.All(reference => manifest.CodeReferences.Contains(reference, StringComparer.Ordinal))
            && manifest.ApprovedAddresses.All(value => IPAddress.TryParse(value, out var ip) && SafeAddress(ip));
    }

    internal static async Task<bool> VerifyAsync(
        ClientRegistration registration,
        RegistrationVerificationManifest manifest,
        IRegistrationNetworkTransport transport,
        CancellationToken ct)
    {
        if (!IsApproved(registration, manifest))
        {
            return false;
        }
        var approved = manifest.ApprovedAddresses.Select(IPAddress.Parse).ToHashSet();
        foreach (var target in Destinations(registration))
        {
            var uri = new Uri(target);
            var addresses = await transport.ResolveAsync(uri.DnsSafeHost, ct);
            if (addresses.Length == 0 || addresses.Any(ip => !SafeAddress(ip) || !approved.Contains(ip)))
            {
                return false;
            }
            if (!await transport.ProbeAsync(uri, addresses[0], ct))
            {
                return false;
            }
        }
        return true;
    }

    private static IEnumerable<string> Destinations(ClientRegistration registration) =>
        registration.RedirectUris.Concat(registration.LogoutUris)
            .Concat([registration.EventEndpointUri!, registration.BackchannelLogoutUri!]).Distinct(StringComparer.Ordinal);

    private static bool SafeAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)
            || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal)
        {
            return false;
        }
        var bytes = ip.GetAddressBytes();
        return ip.AddressFamily != AddressFamily.InterNetwork
            || (bytes[0] is > 0 and < 224 && !(bytes[0] == 169 && bytes[1] == 254));
    }
}
