using Microsoft.Extensions.Options;
using OpenIddict.Server;
using Sankrav.Identity.Application.Common.Options;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sankrav.Identity.Host.Oidc;

internal sealed class NormalizeAuthorizationIssuerHandler(IOptions<IdentityPlatformOptions> options)
    : IOpenIddictServerHandler<ApplyAuthorizationResponseContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyAuthorizationResponseContext>()
            .UseSingletonHandler<NormalizeAuthorizationIssuerHandler>()
            .SetOrder(OpenIddictServerHandlers.Authentication.AttachIssuer.Descriptor.Order + 1)
            .Build();

    public ValueTask HandleAsync(ApplyAuthorizationResponseContext context)
    {
        if (!string.IsNullOrWhiteSpace(context.Response.GetParameter("iss")?.ToString()))
        {
            context.Response.SetParameter("iss", options.Value.IssuerUri.TrimEnd('/'));
        }
        return ValueTask.CompletedTask;
    }
}
