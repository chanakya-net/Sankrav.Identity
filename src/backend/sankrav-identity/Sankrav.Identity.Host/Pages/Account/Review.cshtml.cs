using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Cases;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class ReviewModel(
    IAccountOperations accounts,
    IClientRegistryReader registry,
    IOptions<AccountOptions> config,
    CustomerCases cases)
    : AccountPage(accounts, config.Value)
{
    public IReadOnlyList<(string DisplayName, string Origin)> RegisteredProducts { get; private set; } = [];

    public IReadOnlyList<CustomerCase> OpenCases { get; private set; } = [];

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
        OpenCases = await cases.ReadAsync(ValidatedSession.AccountId, HttpContext.RequestAborted);
        RecordScreen("account_review");
        return Page();
    }

    public async Task<IActionResult> OnPostSubmitAsync(string kind)
    {
        if (ValidatedSession is not { } session)
        {
            return RedirectToPage("/Account/SignIn");
        }
        var operation = kind == "lost_factor" ? SensitiveOperation.EnrollAuthenticator : SensitiveOperation.WholeAccountReview;
        var proof = RequireFreshProofOrRedirect(operation, "/Account/Review", "submit-review");
        if (proof is not null)
        {
            return proof;
        }
        if (!await cases.SubmitAsync(session, kind, HttpContext.RequestAborted))
        {
            return StatusCode(409);
        }
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostWithdrawAsync(Guid id, long version)
    {
        if (ValidatedSession is not { } session)
        {
            return RedirectToPage("/Account/SignIn");
        }
        if (!await cases.WithdrawAsync(session, id, version, HttpContext.RequestAborted))
        {
            return StatusCode(409);
        }
        return RedirectToPage();
    }
}
