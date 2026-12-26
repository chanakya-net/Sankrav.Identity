using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Host.Oidc;

namespace Sankrav.Identity.Host.Pages.Account;

[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class ConfirmLogoutModel(IAccountOperations accounts, IOptions<AccountOptions> config, LogoutFlow flow)
    : AccountPage(accounts, config.Value)
{
    public IActionResult OnGet(string? ticket)
    {
        Response.Headers["Referrer-Policy"] = "no-referrer";
        Response.Headers.XFrameOptions = "DENY";
        Response.Headers.Append("Content-Security-Policy", "frame-ancestors 'none'");
        return Current(ticket) is null ? LogoutFlow.Failure(HttpContext, StatusCodes.Status400BadRequest) : Page();
    }

    public async Task<IActionResult> OnPostAsync(string? ticket)
    {
        var intent = Current(ticket);
        if (intent is null || !await flow.AllowedAsync(intent, HttpContext.RequestAborted))
        {
            return LogoutFlow.Failure(HttpContext, StatusCodes.Status400BadRequest);
        }

        var status = await flow.RevokeAsync(HttpContext, intent, null);
        if (status != 200)
        {
            return LogoutFlow.Failure(HttpContext, status);
        }

        Response.Headers.Location = intent.Redirect is null ? "/Account/SignIn" : flow.Completion(intent);
        return StatusCode(StatusCodes.Status303SeeOther);
    }

    private LogoutIntent? Current(string? ticket) =>
        ValidatedSession is { } active && flow.Read(ticket, "confirm") is { } intent
            && intent.Account == active.AccountId && intent.Sid == active.SessionId ? intent : null;
}
