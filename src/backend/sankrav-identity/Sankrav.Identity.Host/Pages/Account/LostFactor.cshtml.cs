using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Cases;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class LostFactorModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    CustomerCases cases,
    TimeProvider clock) : AccountPage(accounts, config.Value)
{
    public bool Submitted { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var pending = PortalProtectedTokens.ReadPendingMfaSignIn(HttpContext, clock.GetUtcNow());
        if (pending is null)
        {
            return RedirectToPage("/Account/SignIn");
        }
        if (await cases.RequiresRecoveryEnrollmentAsync(pending.AccountId, pending.Revision, HttpContext.RequestAborted))
        {
            return RedirectToPage("/Account/RecoveryEnrollment");
        }
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var pending = PortalProtectedTokens.ReadPendingMfaSignIn(HttpContext, clock.GetUtcNow());
        if (pending is null)
        {
            return RedirectToPage("/Account/SignIn");
        }
        if (await cases.RequiresRecoveryEnrollmentAsync(pending.AccountId, pending.Revision, HttpContext.RequestAborted))
        {
            return RedirectToPage("/Account/RecoveryEnrollment");
        }
        await cases.SubmitPendingRecoveryAsync(pending.AccountId, pending.Revision, HttpContext.RequestAborted);
        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        Submitted = true;
        return Page();
    }
}
