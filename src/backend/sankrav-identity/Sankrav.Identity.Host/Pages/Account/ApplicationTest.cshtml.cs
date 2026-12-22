using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Middleware;

namespace Sankrav.Identity.Host.Pages.Account;

/// <summary>Opens the one-time link of a built-in application test. Only a click uses it, so a link preview cannot.</summary>
public sealed class ApplicationTestModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry,
    ISessionService sessions,
    IApplicationTests tests)
    : AccountPage(accounts, config.Value)
{
    // The application may require two methods. The temporary account stands in for a person who used both.
    private static readonly string[] Methods = ["password", "totp", "mfa"];

    [BindProperty(SupportsGet = true)]
    public string? Ticket { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var clientId = Ticket is { Length: 43 } ticket ? await tests.FindClientAsync(ticket, HttpContext.RequestAborted) : null;
        if (await AllowRedirectAsync(clientId) is not { } client)
        {
            return Unavailable();
        }

        ProductDisplayName = client.DisplayName;
        RecordScreen("application_test");
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var ct = HttpContext.RequestAborted;
        var account = Ticket is { Length: 43 } ticket ? await tests.ClaimAsync(ticket, ct) : null;
        if (account is null || await AllowRedirectAsync(account.ClientId) is not { } client)
        {
            return Unavailable();
        }

        if (ValidatedSession is { } active)
        {
            _ = await sessions.SignOutSessionAsync(active.AccountId, active.SessionId, "switch_account", ct);
        }

        PortalProtectedTokens.ClearSignInState(HttpContext);
        var sid = MinimalSessionProvider.GenerateSessionId();
        var device = DescribeDevice(Request.Headers.UserAgent.ToString());
        var created = await sessions.CreateSessionAsync(
            new CreateSessionCommand(account.Id, sid, account.SecurityRevision, Methods, SessionModes.Browser, device),
            ct);
        if (created.IsError)
        {
            return Failure(created.FirstError);
        }

        await WriteAccountCookieAsync(
            account.Id,
            sid,
            account.SecurityRevision,
            Methods,
            created.Value.AuthTimeUtc,
            created.Value);
        RecordScreen("application_test", "started");
        return Redirect(PublicOrigin(client));
    }

    private async Task<ClientRegistration?> AllowRedirectAsync(string? clientId)
    {
        if (clientId is null || await registry.FindByClientIdAsync(clientId, HttpContext.RequestAborted) is not { } client)
        {
            return null;
        }

        HttpContext.Items[SecurityHeadersMiddleware.OidcFormActionOriginItemKey] = PublicOrigin(client);
        return client;
    }

    private static string PublicOrigin(ClientRegistration client) =>
        new Uri(client.RedirectUris[0]).GetLeftPart(UriPartial.Authority);

    private PageResult Unavailable()
    {
        Response.StatusCode = StatusCodes.Status404NotFound;
        return Page();
    }
}
