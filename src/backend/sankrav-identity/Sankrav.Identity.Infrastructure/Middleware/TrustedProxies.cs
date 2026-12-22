using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;

namespace Sankrav.Identity.Infrastructure.Middleware;

/// <summary>Restores the visitor's address and HTTPS from headers, but only when a listed proxy sent them.</summary>
public static class TrustedProxies
{
    public static ForwardedHeadersOptions CreateOptions(IEnumerable<string> trustedCidrs)
    {
        ArgumentNullException.ThrowIfNull(trustedCidrs);
        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
            ForwardLimit = 2,
        };
        foreach (var cidr in trustedCidrs)
        {
            options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(cidr));
        }

        return options;
    }
}
