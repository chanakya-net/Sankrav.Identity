using System.Security.Claims;
using ErrorOr;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Middleware;

namespace Sankrav.Identity.Host.Pages.Account;

public abstract class AccountPage(IAccountOperations accounts, AccountOptions options) : PageModel
{
    protected IAccountOperations Accounts => accounts;
    public AccountOptions Options => options;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    protected RequestOrigin Origin
    {
        get
        {
            var address = HttpContext.Connection.RemoteIpAddress;
            var ip = address?.MapToIPv6().GetAddressBytes();
            var length = address?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                || address?.IsIPv4MappedToIPv6 == true ? 15 : 8;
            return new RequestOrigin("accounts", ip is null ? "local" : Convert.ToHexString(ip.AsSpan(0, length)));
        }
    }

    protected bool IsAllowedAuthorizeReturnUrl(string? candidate) =>
        !string.IsNullOrWhiteSpace(candidate)
        && Url.IsLocalUrl(candidate)
        && candidate.StartsWith("/connect/authorize", StringComparison.Ordinal);

    protected string? SafeReturnUrl => IsAllowedAuthorizeReturnUrl(ReturnUrl) ? ReturnUrl : null;

    protected async Task<string?> ResolveTrustedClientContextAsync(IClientRegistryReader registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        var safe = SafeReturnUrl;
        if (safe is null)
        {
            return null;
        }

        var queryIndex = safe.IndexOf('?', StringComparison.Ordinal);
        if (queryIndex < 0 || queryIndex >= safe.Length - 1)
        {
            return null;
        }

        var parsed = QueryHelpers.ParseQuery(safe[queryIndex..]);
        var clientId = parsed.TryGetValue("client_id", out var clientValues) ? clientValues.FirstOrDefault() : null;
        if (string.IsNullOrWhiteSpace(clientId))
        {
            return null;
        }

        var client = await registry.FindByClientIdAsync(clientId, HttpContext.RequestAborted);
        if (client is not { Disabled: false })
        {
            return null;
        }

        // Allow Chromium form-action redirect chain ONLY to the exact registered redirect_uri origin.
        var redirectUri = parsed.TryGetValue("redirect_uri", out var redirectValues) ? redirectValues.FirstOrDefault() : null;
        if (!string.IsNullOrWhiteSpace(redirectUri)
            && client.HasRedirectUri(redirectUri)
            && Uri.TryCreate(redirectUri, UriKind.Absolute, out var targetUri))
        {
            HttpContext.Items[SecurityHeadersMiddleware.OidcFormActionOriginItemKey] =
                targetUri.GetLeftPart(UriPartial.Authority);
        }

        return client.DisplayName;
    }

    protected IActionResult Failure(Error error)
    {
        if (error == Errors.Account.Unavailable)
        {
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            Response.Headers.RetryAfter = options.CooldownSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        ModelState.Clear();
        ModelState.AddModelError("", error == Errors.Account.Review ? Errors.Account.Restart.Description : error.Description);
        return Page();
    }

    protected async Task<IActionResult> StartAsync(ProofRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var result = await accounts.RequestAsync(request, HttpContext.RequestAborted);
        if (result.IsError)
        {
            return Failure(result.FirstError);
        }

        return RedirectToPage("Verify", new { id = result.Value, purpose = request.Purpose, returnUrl = SafeReturnUrl });
    }

    protected async Task<IActionResult> CompleteAsync(Application.Accounts.Authentication auth)
    {
        ArgumentNullException.ThrowIfNull(auth);
        var culture = System.Globalization.CultureInfo.InvariantCulture;
        var sid = MinimalSessionProvider.GenerateSessionId();
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, auth.Actor.ToString()),
            new Claim("sid", sid),
            new Claim("security_revision", auth.Revision.ToString(culture)),
            new Claim("amr", auth.Method),
            new Claim("auth_time", auth.At.ToUnixTimeSeconds().ToString(culture)),
        ], IdentityConstants.ApplicationScheme);
        await HttpContext.SignInAsync(IdentityConstants.ApplicationScheme, new ClaimsPrincipal(identity));

        if (SafeReturnUrl is { } resumeUrl)
        {
            return LocalRedirect(resumeUrl);
        }

        return RedirectToPage("SignIn", new { complete = true });
    }
}
