using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class ReviewModel(
    IAccountOperations accounts,
    IClientRegistryReader registry,
    IOptions<AccountOptions> config)
    : AccountPage(accounts, config.Value)
{
    public IReadOnlyList<(string DisplayName, string Origin)> RegisteredProducts { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync()
    {
        if (ValidatedSession is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        // Only link to verified, registered product origins from the server-side client registry.
        var clients = await registry.GetActiveClientsAsync(HttpContext.RequestAborted);
        RegisteredProducts = clients
            .Where(c => c.PrimaryOrigin() is not null)
            .GroupBy(c => c.PrimaryOrigin()!, StringComparer.OrdinalIgnoreCase)
            .Select(g => (g.First().DisplayName, g.Key))
            .ToArray();
        RecordScreen("account_review");
        return Page();
    }
}
