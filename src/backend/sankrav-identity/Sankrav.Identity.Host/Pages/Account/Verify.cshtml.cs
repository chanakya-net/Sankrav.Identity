using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class VerifyModel(IAccountOperations accounts, IOptions<AccountOptions> config)
    : AccountPage(accounts, config.Value)
{
    public Guid Id { get; private set; }
    public ProofPurpose Purpose { get; private set; }
    public bool Complete { get; private set; }

    public void OnGet(Guid id, ProofPurpose purpose)
    {
        Id = id;
        Purpose = purpose;
    }

    public async Task<IActionResult> OnPostAsync(
        [FromForm] Guid id,
        [FromForm] ProofPurpose purpose,
        [FromForm] string value,
        [FromForm] string? password)
    {
        Id = id;
        Purpose = purpose;
        var proof = new Proof(id, purpose, value);
        if (purpose == ProofPurpose.Reset)
        {
            var reset = await Accounts.ResetAsync(proof, password ?? "", Origin, HttpContext.RequestAborted);
            if (reset.IsError)
            {
                return Failure(reset.FirstError);
            }
        }
        else
        {
            var result = await Accounts.VerifyAsync(proof, Origin, HttpContext.RequestAborted);
            if (result.IsError)
            {
                return Failure(result.FirstError);
            }

            if (purpose == ProofPurpose.Phone)
            {
                return await CompleteAsync(result.Value);
            }
        }

        Complete = true;
        ModelState.Clear();
        return Page();
    }
}
