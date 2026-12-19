using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class IndexModel(
    IAccountOperations accounts,
    IPortalOperations portal,
    IOptions<AccountOptions> config)
    : AccountPage(accounts, config.Value)
{
    public PersonalDetailsSnapshot? Profile { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        var result = await portal.GetPersonalDetailsAsync(active.AccountId, HttpContext.RequestAborted);
        if (result.IsError)
        {
            return Failure(result.FirstError);
        }

        Profile = result.Value;
        RecordScreen("account_home");
        return Page();
    }
}
