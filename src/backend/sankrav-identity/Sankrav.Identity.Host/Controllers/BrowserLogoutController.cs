using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Oidc;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sankrav.Identity.Host.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
public sealed class BrowserLogoutController(
    LogoutFlow logout,
    IClientRegistryReader registry,
    ISubjectProvider subjectProvider,
    IConfiguration configuration) : ControllerBase
{
    [HttpGet("/connect/logout")]
    [HttpPost("/connect/logout")]
    public async Task<IActionResult> Logout(CancellationToken cancellationToken)
    {
        var request = HttpContext.GetOpenIddictServerRequest();
        if (request is null || request.State?.Length > 512 || request.PostLogoutRedirectUri?.Length > 2048)
        {
            return LogoutFlow.Failure(HttpContext, 400);
        }

        var active = HttpContext.Items[AccountCookie.ValidatedStateKey] as AuthenticatedCookieState;
        var (intent, origin) = await ResolveAsync(request, active, cancellationToken);
        if (intent is null || !await logout.AllowedAsync(intent, cancellationToken))
        {
            return LogoutFlow.Failure(HttpContext, 400);
        }

        if (request.HasParameter("completion"))
        {
            var proof = logout.Read((string?)request.GetParameter("completion"), "complete");
            if (proof is null || proof.Client != intent.Client || proof.Redirect != intent.Redirect || proof.State != request.State
                || request.IdTokenHint is not null)
            {
                return LogoutFlow.Failure(HttpContext, 400);
            }
        }
        else if (active is not null)
        {
            if (origin is null || configuration.GetValue<bool>("OidcServer:ConfirmEveryLogout"))
            {
                return RedirectToPage("/Account/ConfirmLogout", new { ticket = logout.Protect(intent, "confirm") });
            }

            var status = await logout.RevokeAsync(HttpContext, intent, origin);
            if (status == 409)
            {
                return RedirectToPage("/Account/ConfirmLogout", new { ticket = logout.Protect(intent, "confirm") });
            }
            if (status != 200)
            {
                return LogoutFlow.Failure(HttpContext, status);
            }
        }

        if (!string.IsNullOrWhiteSpace(request.PostLogoutRedirectUri))
        {
            return SignOut(
                new AuthenticationProperties { RedirectUri = request.PostLogoutRedirectUri },
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        return Redirect("/Account/SignIn");
    }

    private async Task<(LogoutIntent? Intent, string? Origin)> ResolveAsync(
        OpenIddictRequest request, AuthenticatedCookieState? active, CancellationToken cancellationToken)
    {
        var hint = HttpContext.Items[OidcHttpContextKeys.LogoutHint] as ClaimsPrincipal;
        var clientId = request.ClientId;
        var redirect = request.PostLogoutRedirectUri;
        string? origin = null;
        if (request.IdTokenHint is not null)
        {
            var audience = hint?.GetAudiences() ?? [];
            var party = hint?.GetClaim(Claims.AuthorizedParty);
            if (hint is null || audience.Length != 1 || (party is not null && party != audience[0])
                || (clientId is not null && clientId != audience[0])
                || (active is not null && (hint.GetClaim(Claims.Subject) != subjectProvider.GetSubject(active.AccountId)
                    || hint.GetClaim("sid") != active.SessionId)))
            {
                return (null, null);
            }

            clientId = audience[0];
            origin = (await registry.FindByClientIdAsync(clientId, cancellationToken))?.Product;
        }

        if (clientId is null && redirect is not null)
        {
            var clients = await registry.GetActiveClientsAsync(cancellationToken);
            var matches = clients.Where(c => c.HasLogoutUri(redirect)).Take(2).ToArray();
            if (matches.Length != 1)
            {
                return (null, null);
            }
            clientId = matches[0].ClientId;
        }

        var intent = new LogoutIntent(active?.AccountId ?? Guid.Empty, active?.SessionId ?? "", clientId, redirect, request.State);
        return (intent, origin);
    }
}
