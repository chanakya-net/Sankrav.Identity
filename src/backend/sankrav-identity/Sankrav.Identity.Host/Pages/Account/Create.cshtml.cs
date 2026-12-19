using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class CreateModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry)
    : AccountPage(accounts, config.Value)
{
    public async Task OnGetAsync()
    {
        await ResolveTrustedClientAsync(registry);
        RecordScreen("create");
    }

    public async Task<IActionResult> OnPostAsync(
        [FromForm] string name,
        [FromForm] string language,
        [FromForm] string destination,
        [FromForm] string? password,
        [FromForm] bool accepted,
        [FromForm] bool phone)
    {
        await ResolveTrustedClientAsync(registry);
        var purpose = phone ? ProofPurpose.Phone : ProofPurpose.Enrollment;
        var resolvedLanguage = Localizer.IsSupported(language)
            ? Localizer.Negotiate(language, null, null)
            : CurrentLocale;
        var masked = ContactMasker.Mask(phone ? "phone" : "email", destination);
        RecordScreen("create", "submit");
        return await StartAsync(
            new ProofRequest(purpose, destination, Origin, new Registration(name, resolvedLanguage, accepted), password),
            masked);
    }
}
