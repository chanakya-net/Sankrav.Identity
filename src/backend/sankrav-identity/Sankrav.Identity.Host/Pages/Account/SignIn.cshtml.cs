using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class SignInModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry)
    : AccountPage(accounts, config.Value)
{
    public bool SignedIn { get; private set; }
    public string? ProductDisplayName { get; private set; }
    public string? LoginHint { get; private set; }
    public bool ContactRequired { get; private set; }

    public async Task OnGetAsync(
        bool complete,
        [FromQuery(Name = "login_hint")] string? loginHint = null,
        [FromQuery(Name = "contact_required")] bool contactRequired = false)
    {
        SignedIn = complete && User.Identity?.IsAuthenticated == true;
        LoginHint = string.IsNullOrWhiteSpace(loginHint) ? null : loginHint.Trim();
        ContactRequired = contactRequired;
        await LoadTrustedProductNameAsync();
    }

    public async Task<IActionResult> OnPostAsync([FromForm] string identifier, [FromForm] string password)
    {
        await LoadTrustedProductNameAsync();
        var result = await Accounts.SignInAsync(identifier, password, Origin, HttpContext.RequestAborted);
        return result.IsError ? Failure(result.FirstError) : await CompleteAsync(result.Value);
    }

    public async Task<IActionResult> OnPostCodeAsync([FromForm] string phone)
    {
        await LoadTrustedProductNameAsync();
        return await StartAsync(new ProofRequest(ProofPurpose.Phone, phone, Origin));
    }

    public async Task<IActionResult> OnPostResetAsync([FromForm] string destination)
    {
        await LoadTrustedProductNameAsync();
        return await StartAsync(new ProofRequest(ProofPurpose.Reset, destination, Origin));
    }

    private async Task LoadTrustedProductNameAsync() =>
        ProductDisplayName = await ResolveTrustedClientContextAsync(registry);
}
