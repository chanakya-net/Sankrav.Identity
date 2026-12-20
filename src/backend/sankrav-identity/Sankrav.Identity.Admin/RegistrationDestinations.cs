using System.Net;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Admin;

internal static class RegistrationDestinations
{
    internal static bool Allowed(ClientRegistration registration, IConfiguration configuration)
    {
        if (!registration.IsConfidential || registration.Platform != "web"
            || registration.BackchannelLogoutUri is null || registration.EventEndpointUri is null)
        {
            return false;
        }

        var section = configuration.GetSection("RegistrationDestinations")
            .GetSection(registration.Environment).GetSection(registration.Product);
        var owner = section["Owner"];
        var origins = section.GetSection("Origins").Get<string[]>() ?? [];
        var credentials = section.GetSection("CodeRedemptionReferences").Get<string[]>() ?? [];
        var events = section["EventEndpoint"];
        var logout = section["BackchannelLogoutEndpoint"];
        var endpoints = registration.RedirectUris.Concat(registration.LogoutUris)
            .Concat([registration.BackchannelLogoutUri, registration.EventEndpointUri]);
        return owner == registration.Owner && origins.Length > 0
            && events == registration.EventEndpointUri && logout == registration.BackchannelLogoutUri
            && registration.KeyReferences.All(reference => credentials.Contains(reference, StringComparer.Ordinal))
            && endpoints.All(endpoint => IsApproved(endpoint, origins));
    }

    private static bool IsApproved(string endpoint, string[] origins)
    {
        return Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)
            && uri.UserInfo.Length == 0 && uri.Scheme == Uri.UriSchemeHttps
            && !IPAddress.TryParse(uri.Host, out _)
            && origins.Contains(uri.GetLeftPart(UriPartial.Authority), StringComparer.Ordinal);
    }
}
