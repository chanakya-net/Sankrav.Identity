using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class SignInModel(IAccountOperations accounts, IOptions<AccountOptions> config)
    : AccountPage(accounts, config.Value)
{
    public bool SignedIn { get; private set; }
    public void OnGet(bool complete) => SignedIn = complete && User.Identity?.IsAuthenticated == true;

    public async Task<IActionResult> OnPostAsync([FromForm] string identifier, [FromForm] string password)
    {
        var result = await Accounts.SignInAsync(identifier, password, Origin, HttpContext.RequestAborted);
        return result.IsError ? Failure(result.FirstError) : await CompleteAsync(result.Value);
    }

    public Task<IActionResult> OnPostCodeAsync([FromForm] string phone) =>
        StartAsync(new ProofRequest(ProofPurpose.Phone, phone, Origin));

    public Task<IActionResult> OnPostResetAsync([FromForm] string destination) =>
        StartAsync(new ProofRequest(ProofPurpose.Reset, destination, Origin));
}
