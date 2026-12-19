using System.Security.Claims;
using ErrorOr;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Host.Pages.Account;

public abstract class AccountPage(IAccountOperations accounts, AccountOptions options) : PageModel
{
    protected IAccountOperations Accounts => accounts;
    public AccountOptions Options => options;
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

        return RedirectToPage("Verify", new { id = result.Value, purpose = request.Purpose });
    }

    protected async Task<IActionResult> CompleteAsync(Application.Accounts.Authentication auth)
    {
        ArgumentNullException.ThrowIfNull(auth);
        var culture = System.Globalization.CultureInfo.InvariantCulture;
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, auth.Actor.ToString()),
            new Claim("security_revision", auth.Revision.ToString(culture)),
            new Claim("amr", auth.Method),
            new Claim("auth_time", auth.At.ToUnixTimeSeconds().ToString(culture)),
        ], IdentityConstants.ApplicationScheme);
        await HttpContext.SignInAsync(IdentityConstants.ApplicationScheme, new ClaimsPrincipal(identity));
        return RedirectToPage("SignIn", new { complete = true });
    }
}
