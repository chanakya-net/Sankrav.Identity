using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace Sankrav.Identity.Publisher;

internal static class Listeners
{
    internal static void Configure(KestrelServerOptions server, bool behindProxy)
    {
        server.Limits.MaxRequestBodySize = 32768;
        server.ListenAnyIP(8080);
        if (behindProxy)
        {
            return;
        }
        server.ListenAnyIP(8443, endpoint => endpoint.UseHttps(tls =>
        {
            tls.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            // TLS proves key possession. Every route separately pins the exact leaf to an independent authority record.
            tls.ClientCertificateValidation = (cert, _, _) => ForwardedCertificates.IsCurrent(cert);
        }));
    }
}
