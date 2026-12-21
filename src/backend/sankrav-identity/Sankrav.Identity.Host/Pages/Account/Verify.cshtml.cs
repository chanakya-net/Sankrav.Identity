using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class VerifyModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry,
    TimeProvider clock)
    : AccountPage(accounts, config.Value)
{
    public Guid Id { get; private set; }
    public ProofPurpose Purpose { get; private set; }
    public string? MaskedDestination { get; private set; }
    public string SessionMode { get; private set; } = SessionModes.Browser;
    public bool CanResend { get; private set; }
    public bool Complete { get; private set; }
    private string? RegistrationBinding { get; set; }

    public async Task OnGetAsync(Guid id, ProofPurpose purpose, string? mode = null)
    {
        Id = id;
        Purpose = purpose;
        SessionMode = SessionModes.Normalize(mode);
        await ResolveTrustedClientAsync(registry);
        PopulateResendContext(purpose);
        RecordScreen("verify");
    }

    public async Task<IActionResult> OnPostResendAsync(
        [FromForm] Guid id,
        [FromForm] ProofPurpose purpose,
        [FromForm] string? mode = null)
    {
        Id = id;
        Purpose = purpose;
        SessionMode = SessionModes.Normalize(mode);
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var resend = PopulateResendContext(purpose);
        if (resend is null || string.IsNullOrWhiteSpace(resend.Destination))
        {
            return Failure(Domain.Common.Errors.Errors.Account.Restart);
        }

        Application.Accounts.Authentication? recent = null;
        if (purpose == ProofPurpose.Change)
        {
            if (ValidatedSession is not { } active)
            {
                return RedirectToPage("/Account/SignIn");
            }

            recent = new Application.Accounts.Authentication(
                active.AccountId,
                active.SecurityRevision,
                active.Amr.Count > 0 ? active.Amr[0] : "password",
                active.AuthTimeUtc,
                SessionId: active.SessionId,
                Language: active.AccountLanguage);
        }

        var registration = purpose == ProofPurpose.Phone && !string.IsNullOrWhiteSpace(resend.RegName)
            ? new Registration(resend.RegName, resend.RegLanguage ?? CurrentLocale, true)
            : null;
        return await StartAsync(
            new ProofRequest(purpose, resend.Destination, Origin, registration, Recent: recent),
            resend.MaskedDestination,
            resend.SessionMode);
    }

    public async Task<IActionResult> OnPostAsync(
        [FromForm] Guid id,
        [FromForm] ProofPurpose purpose,
        [FromForm] string value,
        [FromForm] string? password,
        [FromForm] string? mode = null)
    {
        Id = id;
        Purpose = purpose;
        SessionMode = SessionModes.Normalize(mode);
        var client = await ResolveTrustedClientAsync(registry);
        if (AdmissionRedirect(client) is { } blocked)
        {
            return blocked;
        }
        PopulateResendContext(purpose);

        var proof = new Proof(id, purpose, value, Recent(purpose));
        if (purpose == ProofPurpose.Enrollment && BoundEnrollment)
        {
            proof = proof with { BrowserBinding = RegistrationBinding };
            if (proof.BrowserBinding is null)
            {
                return Failure(Domain.Common.Errors.Errors.Account.Restart);
            }
        }

        if (purpose == ProofPurpose.Reset)
        {
            return await ResetPasswordAsync(proof, password);
        }

        var result = await Accounts.VerifyAsync(proof, Origin, HttpContext.RequestAborted);
        if (result.IsError)
        {
            return Failure(result.FirstError);
        }

        PortalProtectedTokens.ClearResendState(HttpContext);
        if (proof.BrowserBinding is not null)
        {
            PortalProtectedTokens.ClearRegistration(HttpContext, id);
            // Only a single-use pending enrollment challenge can produce this result. Never trust the posted remember mode.
            return await CompleteAsync(result.Value, SessionModes.Browser);
        }
        if (purpose == ProofPurpose.Phone)
        {
            return await CompleteAsync(result.Value, SessionMode);
        }

        if (purpose == ProofPurpose.Change && ValidatedSession is { } current)
        {
            var now = clock.GetUtcNow();
            var refreshed = new ProviderSessionRecord(
                current.SessionId,
                current.SessionMode,
                current.AuthTimeUtc,
                now.AddDays(PortalSettings.RememberedIdleDays),
                now.AddHours(PortalSettings.BrowserAbsoluteHours),
                current.Amr);
            await WriteAccountCookieAsync(
                current.AccountId,
                current.SessionId,
                result.Value.Revision,
                current.Amr,
                current.AuthTimeUtc,
                refreshed);
            return SafeReturnUrl is { } resume ? LocalRedirect(resume) : RedirectToPage("/Account/PersonalDetails", new { saved = true });
        }

        Complete = true;
        ModelState.Clear();
        return Page();
    }

    private Application.Accounts.Authentication? Recent(ProofPurpose purpose) =>
        purpose == ProofPurpose.Change && ValidatedSession is { } active
            ? new Application.Accounts.Authentication(
                active.AccountId,
                active.SecurityRevision,
                active.Amr.Count > 0 ? active.Amr[0] : "password",
                active.AuthTimeUtc,
                SessionId: active.SessionId,
                Language: active.AccountLanguage)
            : null;

    private async Task<IActionResult> ResetPasswordAsync(Proof proof, string? password)
    {
        var reset = await Accounts.ResetAsync(proof, password ?? string.Empty, Origin, HttpContext.RequestAborted);
        if (reset.IsError)
        {
            return Failure(reset.FirstError);
        }

        PortalProtectedTokens.ClearResendState(HttpContext);
        if (InvitationInteraction.ResumeAfterReset(HttpContext, proof.Id, clock.GetUtcNow()))
        {
            return RedirectToPage(InvitationModel.PagePath);
        }
        Complete = true;
        ModelState.Clear();
        return Page();
    }

    private PendingResendState? PopulateResendContext(ProofPurpose purpose)
    {
        var now = clock.GetUtcNow();
        if (purpose == ProofPurpose.Enrollment && BoundEnrollment && SafeReturnUrl is { } resume)
        {
            var state = PortalProtectedTokens.Registration(HttpContext, Id, resume, now);
            RegistrationBinding = state?.Binding;
            MaskedDestination = SharedDeviceMode ? null : state?.Masked;
            return null;
        }

        var resend = PortalProtectedTokens.ReadResendState(HttpContext, now);
        var matches = resend is not null && string.Equals(resend.Purpose, purpose.ToString(), StringComparison.Ordinal);
        // Never reflect untrusted ?masked= query text; read strictly from signed server state.
        MaskedDestination = matches ? resend!.MaskedDestination : null;
        CanResend = matches && !string.IsNullOrWhiteSpace(resend!.Destination);
        return matches ? resend : null;
    }
}
