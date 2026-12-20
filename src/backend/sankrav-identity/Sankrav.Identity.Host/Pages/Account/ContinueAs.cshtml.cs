using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Host.Oidc;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class ContinueAsModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry,
    ISessionService sessions,
    TimeProvider clock)
    : AccountPage(accounts, config.Value)
{
    public string? MaskedIdentity { get; private set; }
    public string? DisplayName { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var client = await ResolveTrustedClientAsync(registry);
        if (AdmissionRedirect(client) is { } blocked)
        {
            return blocked;
        }

        var active = ValidatedSession;
        if (active is null
            || client is null
            || SharedDeviceMode
            || string.Equals(active.SessionMode, SessionModes.Shared, StringComparison.OrdinalIgnoreCase))
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl, shared = SharedDeviceMode ? "true" : null });
        }

        DisplayName = active.DisplayName;
        MaskedIdentity = active.MaskedIdentifier;
        RecordScreen("continue_as");
        return Page();
    }

    public async Task<IActionResult> OnPostContinueAsync()
    {
        var client = await ResolveTrustedClientAsync(registry);
        if (AdmissionRedirect(client) is { } blocked)
        {
            return blocked;
        }

        var active = ValidatedSession;
        var (clientId, state) = ExtractAuthorizeClientAndState();
        if (active is null || client is null || string.IsNullOrWhiteSpace(clientId) || SafeReturnUrl is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        OidcReauthChallenge.IssueContinueConfirmation(HttpContext, clientId, state ?? string.Empty, active.SessionId, clock.GetUtcNow());
        IdentityTelemetry.PortalContinueChoiceCounter.Add(
            1,
            new KeyValuePair<string, object?>("client", client.ClientId),
            new KeyValuePair<string, object?>("locale", CurrentLocale),
            new KeyValuePair<string, object?>("outcome", "continue"));
        return LocalRedirect(SafeReturnUrl);
    }

    public async Task<IActionResult> OnPostSwitchAsync()
    {
        var client = await ResolveTrustedClientAsync(registry);
        if (ValidatedSession is { } active)
        {
            _ = await sessions.SignOutSessionAsync(active.AccountId, active.SessionId, "switch_account", HttpContext.RequestAborted);
        }

        Authentication.PortalProtectedTokens.ClearResendState(HttpContext);
        Authentication.PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        IdentityTelemetry.PortalContinueChoiceCounter.Add(
            1,
            new KeyValuePair<string, object?>("client", client?.ClientId ?? "portal"),
            new KeyValuePair<string, object?>("locale", CurrentLocale),
            new KeyValuePair<string, object?>("outcome", "switch"));
        return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
    }
}
