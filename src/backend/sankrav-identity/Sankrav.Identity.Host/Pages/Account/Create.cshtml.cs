using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class CreateModel(IAccountOperations accounts, IOptions<AccountOptions> config)
    : AccountPage(accounts, config.Value)
{
    public Task<IActionResult> OnPostAsync(
        [FromForm] string name,
        [FromForm] string language,
        [FromForm] string destination,
        [FromForm] string? password,
        [FromForm] bool accepted,
        [FromForm] bool phone)
    {
        var purpose = phone ? ProofPurpose.Phone : ProofPurpose.Enrollment;
        return StartAsync(new ProofRequest(purpose, destination, Origin, new Registration(name, language, accepted), password));
    }
}
