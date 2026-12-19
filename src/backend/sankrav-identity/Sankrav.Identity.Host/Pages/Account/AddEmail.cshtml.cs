using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class AddEmailModel(
    IAccountOperations accounts,
    IClientRegistryReader registry,
    IOptions<AccountOptions> config,
    TimeProvider clock)
    : AccountPage(accounts, config.Value)
{
    public string? EmailHint { get; private set; }
    public Guid? ChallengeId { get; private set; }
    public string? MaskedEmail { get; private set; }
    public bool CanResend { get; private set; }

    public async Task<IActionResult> OnGetAsync(
        [FromQuery(Name = "login_hint")] string? loginHint = null,
        Guid? challengeId = null,
        string? focus = null)
    {
        await ResolveTrustedClientAsync(registry, cancelErrorCode: "contact_required");
        if (ValidatedSession is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl, login_hint = loginHint });
        }

        if (ValidatedSession.EmailVerified && SafeReturnUrl is { } resume)
        {
            return LocalRedirect(resume);
        }

        if (!challengeId.HasValue
            && RequireFreshProofOrRedirect(SensitiveOperation.AddOrReplaceContact, "/Account/AddEmail", "addemail-input")
                is { } stepUp)
        {
            return stepUp;
        }

        ViewData["FocusTarget"] = focus;
        EmailHint = string.IsNullOrWhiteSpace(loginHint) ? null : loginHint.Trim();
        ChallengeId = challengeId;
        var resend = Authentication.PortalProtectedTokens.ReadResendState(HttpContext, clock.GetUtcNow());
        CanResend = challengeId.HasValue
            && resend is not null
            && string.Equals(resend.Purpose, ProofPurpose.Change.ToString(), StringComparison.Ordinal);
        // Never reflect untrusted ?masked= query text; read strictly from signed server state.
        MaskedEmail = CanResend ? resend!.MaskedDestination : null;
        RecordScreen("add_email");
        return Page();
    }

    public async Task<IActionResult> OnPostStartAsync([FromForm] string email)
    {
        await ResolveTrustedClientAsync(registry, cancelErrorCode: "contact_required");
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.AddOrReplaceContact, "/Account/AddEmail", "addemail-input")
            is { } stepUp)
        {
            return stepUp;
        }

        EmailHint = email?.Trim();
        var recent = BuildRecent(active);
        var started = await Accounts.RequestAsync(
            new ProofRequest(ProofPurpose.Change, email ?? string.Empty, Origin, Recent: recent),
            HttpContext.RequestAborted);
        if (started.IsError)
        {
            return Failure(started.FirstError == Errors.Account.Restart ? Errors.Portal.EmailCannotBeAdded : started.FirstError);
        }

        var masked = ContactMasker.MaskEmail(email ?? string.Empty);
        Authentication.PortalProtectedTokens.SetResendState(
            HttpContext,
            new Authentication.PendingResendState(
                ProofPurpose.Change.ToString(),
                email ?? string.Empty,
                masked,
                active.SessionMode,
                clock.GetUtcNow().AddMinutes(15)));

        return RedirectToPage(
            "/Account/AddEmail",
            new
            {
                returnUrl = SafeReturnUrl,
                challengeId = started.Value,
            });
    }

    public async Task<IActionResult> OnPostResendAsync()
    {
        await ResolveTrustedClientAsync(registry, cancelErrorCode: "contact_required");
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        var resend = Authentication.PortalProtectedTokens.ReadResendState(HttpContext, clock.GetUtcNow());
        if (resend is null || !string.Equals(resend.Purpose, ProofPurpose.Change.ToString(), StringComparison.Ordinal))
        {
            return Failure(Errors.Account.Restart);
        }

        return await OnPostStartAsync(resend.Destination);
    }

    public async Task<IActionResult> OnPostVerifyAsync([FromForm] Guid challengeId, [FromForm] string code)
    {
        await ResolveTrustedClientAsync(registry, cancelErrorCode: "contact_required");
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        ChallengeId = challengeId;
        var resend = Authentication.PortalProtectedTokens.ReadResendState(HttpContext, clock.GetUtcNow());
        CanResend = resend is not null
            && string.Equals(resend.Purpose, ProofPurpose.Change.ToString(), StringComparison.Ordinal);
        MaskedEmail = CanResend ? resend!.MaskedDestination : null;
        var recent = BuildRecent(active);
        var verified = await Accounts.VerifyAsync(
            new Proof(challengeId, ProofPurpose.Change, code, recent),
            Origin,
            HttpContext.RequestAborted);
        if (verified.IsError)
        {
            return Failure(verified.FirstError);
        }

        var now = clock.GetUtcNow();
        var session = new ProviderSessionRecord(
            active.SessionId,
            active.SessionMode,
            active.AuthTimeUtc,
            now.AddDays(PortalSettings.RememberedIdleDays),
            now.AddHours(PortalSettings.BrowserAbsoluteHours),
            active.Amr);
        await WriteAccountCookieAsync(
            active.AccountId,
            active.SessionId,
            verified.Value.Revision,
            active.Amr,
            active.AuthTimeUtc,
            session);

        Authentication.PortalProtectedTokens.ClearResendState(HttpContext);
        if (SafeReturnUrl is { } resume)
        {
            var (clientId, state) = ExtractAuthorizeClientAndState();
            if (!string.IsNullOrWhiteSpace(clientId))
            {
                Oidc.OidcReauthChallenge.IssueContinueConfirmation(
                    HttpContext,
                    clientId,
                    state ?? string.Empty,
                    active.SessionId,
                    now);
            }

            return LocalRedirect(resume);
        }

        return RedirectToPage("/Account/PersonalDetails", new { saved = true });
    }

    private static Application.Accounts.Authentication BuildRecent(AuthenticatedCookieState active)
    {
        var method = active.Amr.Any(m => string.Equals(m, "Phone", StringComparison.OrdinalIgnoreCase))
            ? "Phone"
            : "password";
        return new Application.Accounts.Authentication(
            active.AccountId,
            active.SecurityRevision,
            method,
            active.AuthTimeUtc,
            SessionId: active.SessionId,
            Language: active.AccountLanguage);
    }
}
