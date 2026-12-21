using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Delivery;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class CreateModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry,
    IWebHostEnvironment environment,
    IOptions<DeliveryOptions> delivery)
    : AccountPage(accounts, config.Value)
{
    private IReadOnlyList<string> LocalEmailDomains =>
        environment.IsEnvironment("Local") && delivery.Value.RestrictRecipientsToAllowList
            ? delivery.Value.AllowedEmailDomains
            : [];

    public string? LocalEmailHint => LocalEmailDomains.Count == 0
        ? null
        : TF("create.email.local", string.Join(", ", LocalEmailDomains.Select(domain => "@" + domain)));

    public async Task OnGetAsync()
    {
        await ResolveTrustedClientAsync(registry);
        RecordScreen("create");
    }

    public async Task<IActionResult> OnPostAsync(
        [FromForm] string name,
        [FromForm] string language,
        [FromForm] string? destination,
        [FromForm] string? password,
        [FromForm] bool accepted,
        [FromForm] bool phone)
    {
        await ResolveTrustedClientAsync(registry);
        destination ??= string.Empty;
        if (!phone && LocalEmailHint is { } hint
            && !DatabaseSinkOutboundMessageDispatcher.IsEmailDomainAllowed(destination.Trim(), LocalEmailDomains))
        {
            ModelState.Clear();
            ModelState.AddModelError(string.Empty, hint);
            return Page();
        }

        var purpose = phone ? ProofPurpose.Phone : ProofPurpose.Enrollment;
        var resolvedLanguage = Localizer.IsSupported(language)
            ? Localizer.Negotiate(language, null, null)
            : CurrentLocale;
        var masked = ContactMasker.Mask(phone ? "phone" : "email", destination);
        RecordScreen("create", "submit");
        var request = new ProofRequest(purpose, destination, Origin, new Registration(name, resolvedLanguage, accepted), password);
        if (!phone && BoundEnrollment)
        {
            var binding = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            request = request with { BrowserBinding = binding };
        }
        return await StartAsync(request, masked);
    }
}
