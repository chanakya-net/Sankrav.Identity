using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Primitives;

namespace Sankrav.Identity.Publisher;

/// <summary>Reads the client certificate that a listed proxy checked and passed on. From anyone else the header is ignored.</summary>
internal static partial class ForwardedCertificates
{
    internal const string Header = "X-Forwarded-Client-Cert";

    // A comma outside quotes starts a second certificate. A visitor could have added the first one, so that never matches.
    [GeneratedRegex("^(?:(?<name>[A-Za-z]+)=(?:\"(?<value>[^\"]*)\"|(?<value>[^\";,]*))(?:;|\\z))+\\z")]
    private static partial Regex SingleCertificate();

    internal static void Use(WebApplication app, string[] trustedCidrs)
    {
        var proxies = trustedCidrs.Select(System.Net.IPNetwork.Parse).ToArray();
        app.Use((HttpContext context, RequestDelegate next) =>
        {
            if (IsListed(context.Connection.RemoteIpAddress, proxies)
                && Read(context.Request.Headers[Header]) is { } certificate)
            {
                context.Response.RegisterForDispose(certificate);
                context.Connection.ClientCertificate = certificate;
            }
            context.Request.Headers.Remove(Header);
            return next(context);
        });
    }

    internal static bool IsCurrent(X509Certificate2 certificate) =>
        certificate.NotBefore.ToUniversalTime() <= DateTime.UtcNow && certificate.NotAfter.ToUniversalTime() > DateTime.UtcNow;

    private static bool IsListed(IPAddress? sender, System.Net.IPNetwork[] proxies)
    {
        if (sender is null)
        {
            return false;
        }
        var address = sender.IsIPv4MappedToIPv6 ? sender.MapToIPv4() : sender;
        return proxies.Any(proxy => proxy.Contains(address));
    }

    private static X509Certificate2? Read(StringValues header)
    {
        if (header.Count != 1 || SingleCertificate().Match(header[0] ?? "") is not { Success: true } match)
        {
            return null;
        }
        var fields = match.Groups["name"].Captures
            .Zip(match.Groups["value"].Captures, (name, value) => (Name: name.Value, value.Value))
            .ToArray();
        var hashes = fields.Where(field => field.Name == "Hash").ToArray();
        var certificates = fields.Where(field => field.Name == "Cert").ToArray();
        if (hashes.Length != 1 || certificates.Length != 1)
        {
            return null;
        }
        X509Certificate2? certificate = null;
        try
        {
            certificate = X509Certificate2.CreateFromPem(Uri.UnescapeDataString(certificates[0].Value));
            if (IsCurrent(certificate)
                && certificate.GetCertHashString(HashAlgorithmName.SHA256).Equals(hashes[0].Value, StringComparison.OrdinalIgnoreCase))
            {
                return certificate;
            }
        }
        catch (CryptographicException)
        {
            // Not a certificate: the request continues without one and is refused.
        }
        certificate?.Dispose();
        return null;
    }
}
