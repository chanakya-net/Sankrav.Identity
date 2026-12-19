using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class ForgotPasswordModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry)
    : AccountPage(accounts, config.Value)
{
    public bool Sent { get; private set; }

    public async Task OnGetAsync(bool sent = false)
    {
        Sent = sent;
        await ResolveTrustedClientAsync(registry);
        RecordScreen("forgot_password");
    }

    public async Task<IActionResult> OnPostAsync([FromForm] string destination)
    {
        await ResolveTrustedClientAsync(registry);
        return await StartAsync(
            new ProofRequest(ProofPurpose.Reset, destination, Origin),
            ContactMasker.Mask("email", destination));
    }
}
