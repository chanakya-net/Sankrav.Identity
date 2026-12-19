using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class DevicesModel(
    IAccountOperations accounts,
    ISessionService sessions,
    IClientRegistryReader registry,
    IOptions<AccountOptions> config)
    : AccountPage(accounts, config.Value)
{
    public DevicesSnapshot? Snapshot { get; private set; }
    public bool SessionsUnavailable { get; private set; }
    public IReadOnlyList<(string DisplayName, string Origin)> RegisteredProducts { get; private set; } = [];
    public string? PendingPropagationNotice { get; private set; }

    public async Task<IActionResult> OnGetAsync(
        DateTimeOffset? beforeTime = null,
        string? beforeSid = null,
        string? pending = null,
        string? focus = null)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        ViewData["FocusTarget"] = focus;
        // Never reflect untrusted ?pending= text; resolve client IDs strictly against the trusted registry.
        PendingPropagationNotice = await Oidc.OidcReauthChallenge.ResolveTrustedClientNamesAsync(
            registry, pending, HttpContext.RequestAborted);
        await LoadRegisteredProductsAsync();
        var result = await sessions.GetDevicesAsync(
            active.AccountId,
            active.SessionId,
            beforeTime,
            beforeSid,
            HttpContext.RequestAborted);
        if (result.IsError)
        {
            // Never show an empty list as if no sessions exist when session data is unavailable.
            SessionsUnavailable = true;
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            RecordScreen("devices", "unavailable");
            return Page();
        }

        Snapshot = result.Value;
        RecordScreen("devices");
        return Page();
    }

    public async Task<IActionResult> OnPostSignOutHereAsync()
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        var result = await sessions.SignOutSessionAsync(
            active.AccountId,
            active.SessionId,
            "sign_out_here",
            HttpContext.RequestAborted);
        if (result.IsError && result.FirstError != Errors.Portal.SessionNotFound)
        {
            SessionsUnavailable = true;
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return Failure(result.FirstError);
        }

        Authentication.PortalProtectedTokens.ClearResendState(HttpContext);
        Authentication.PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        return RedirectToPage("/Account/SignIn");
    }

    public async Task<IActionResult> OnPostSignOutDeviceAsync([FromForm] string sessionId)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        if (string.Equals(sessionId, active.SessionId, StringComparison.Ordinal))
        {
            return await OnPostSignOutHereAsync();
        }

        var result = await sessions.SignOutSessionAsync(
            active.AccountId,
            sessionId,
            "sign_out_other_device",
            HttpContext.RequestAborted);
        if (result.IsError)
        {
            await LoadRegisteredProductsAsync();
            return Failure(result.FirstError);
        }

        return RedirectToPage("/Account/Devices");
    }

    public async Task<IActionResult> OnPostSignOutEverywhereAsync([FromForm] bool confirmed)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        if (!confirmed)
        {
            return RedirectToPage("/Account/Devices", new { focus = "signout-all-confirm" });
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.SignOutEverywhere, "/Account/Devices", "signout-all-confirm")
            is { } stepUp)
        {
            return stepUp;
        }

        var result = await sessions.SignOutEverywhereAsync(
            active.AccountId,
            active.SecurityRevision,
            HttpContext.RequestAborted);
        if (result.IsError)
        {
            SessionsUnavailable = true;
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return Failure(result.FirstError);
        }

        Authentication.PortalProtectedTokens.ClearResendState(HttpContext);
        Authentication.PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        var pendingIds = result.Value.PendingClientIds is { Count: > 0 } cids
            ? string.Join(",", cids)
            : null;
        return RedirectToPage("/Account/SignIn", new { signedOutAll = true, pending = pendingIds });
    }

    private async Task LoadRegisteredProductsAsync()
    {
        var activeClients = await registry.GetActiveClientsAsync(HttpContext.RequestAborted);
        RegisteredProducts = activeClients
            .Where(c => c.PrimaryOrigin() is not null)
            .GroupBy(c => c.PrimaryOrigin()!, StringComparer.OrdinalIgnoreCase)
            .Select(g => (g.First().DisplayName, g.Key))
            .ToArray();
    }
}
