using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class PersonalDetailsModel(
    IAccountOperations accounts,
    IPortalOperations portal,
    IOptions<AccountOptions> config)
    : AccountPage(accounts, config.Value)
{
    public PersonalDetailsSnapshot? Profile { get; private set; }
    public bool Saved { get; private set; }

    public async Task<IActionResult> OnGetAsync(bool saved = false, string? focus = null)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        Saved = saved;
        ViewData["FocusTarget"] = focus;
        var result = await portal.GetPersonalDetailsAsync(active.AccountId, HttpContext.RequestAborted);
        if (result.IsError)
        {
            return Failure(result.FirstError);
        }

        Profile = result.Value;
        RecordScreen("personal_details");
        return Page();
    }

    public async Task<IActionResult> OnPostProfileAsync(
        [FromForm] string displayName,
        [FromForm] string? givenName,
        [FromForm] string? familyName,
        [FromForm] string language)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        var updated = await portal.UpdateProfileAsync(
            new UpdateProfileCommand(active.AccountId, displayName, givenName, familyName, language),
            HttpContext.RequestAborted);
        if (updated.IsError)
        {
            var reload = await portal.GetPersonalDetailsAsync(active.AccountId, HttpContext.RequestAborted);
            Profile = reload.IsError ? null : reload.Value;
            return Failure(updated.FirstError);
        }

        return RedirectToPage("/Account/PersonalDetails", new { saved = true, lang = language });
    }

    public async Task<IActionResult> OnPostAddContactAsync([FromForm] string destination)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.AddOrReplaceContact, "/Account/PersonalDetails", "contact-destination")
            is { } stepUp)
        {
            return stepUp;
        }

        var method = active.Amr.Any(m => string.Equals(m, "Phone", StringComparison.OrdinalIgnoreCase))
            ? "Phone"
            : "password";
        var recent = new Application.Accounts.Authentication(
            active.AccountId,
            active.SecurityRevision,
            method,
            active.AuthTimeUtc,
            SessionId: active.SessionId,
            Language: active.AccountLanguage);
        var kind = (destination ?? string.Empty).Contains('@', StringComparison.Ordinal) ? "email" : "phone";
        var masked = ContactMasker.Mask(kind, destination);
        var started = await Accounts.RequestAsync(
            new ProofRequest(ProofPurpose.Change, destination ?? string.Empty, Origin, Recent: recent),
            HttpContext.RequestAborted);
        if (started.IsError)
        {
            var reload = await portal.GetPersonalDetailsAsync(active.AccountId, HttpContext.RequestAborted);
            Profile = reload.IsError ? null : reload.Value;
            return Failure(started.FirstError);
        }

        var clock = HttpContext.RequestServices.GetRequiredService<TimeProvider>();
        Authentication.PortalProtectedTokens.SetResendState(
            HttpContext,
            new Authentication.PendingResendState(
                ProofPurpose.Change.ToString(),
                destination ?? string.Empty,
                masked,
                active.SessionMode,
                clock.GetUtcNow().AddMinutes(15)));

        return RedirectToPage(
            "/Account/Verify",
            new
            {
                id = started.Value,
                purpose = ProofPurpose.Change,
            });
    }
}
