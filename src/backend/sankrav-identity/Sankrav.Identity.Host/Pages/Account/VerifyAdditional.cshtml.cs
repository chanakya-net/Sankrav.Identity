using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class VerifyAdditionalModel(
    IAccountOperations accounts,
    IMfaOperations mfa,
    ISessionService sessions,
    IClientRegistryReader registry,
    IOptions<AccountOptions> config,
    TimeProvider clock)
    : AccountPage(accounts, config.Value)
{
    [BindProperty(SupportsGet = true)]
    public string? Mode { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? Target { get; set; }

    public bool IsStepUp => string.Equals(Mode, "stepup", StringComparison.OrdinalIgnoreCase);
    public bool HasMfaEnrolled { get; private set; }
    public bool HasPassword { get; private set; }
    public bool HasVerifiedPhone { get; private set; }
    public string? MaskedPhone { get; private set; }
    public bool StepUpRequiresMfa { get; private set; }
    public Guid? StepUpPhoneChallengeId { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid? phoneChallengeId = null)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        if (IsStepUp)
        {
            if (ValidatedSession is null)
            {
                return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
            }

            PopulateStepUpContext(ValidatedSession);
            StepUpPhoneChallengeId = phoneChallengeId;
            RecordScreen("additional_verification", "stepup");
            return Page();
        }

        var pending = PortalProtectedTokens.ReadPendingMfaSignIn(HttpContext, clock.GetUtcNow());
        if (pending is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        ReturnUrl ??= pending.ReturnUrl;
        HasMfaEnrolled = true;
        RecordScreen("additional_verification", "mfa");
        return Page();
    }

    public async Task<IActionResult> OnPostTotpAsync([FromForm] string code)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        if (IsStepUp)
        {
            return await CompleteStepUpWithTotpAsync(code);
        }

        var pending = PortalProtectedTokens.ReadPendingMfaSignIn(HttpContext, clock.GetUtcNow());
        if (pending is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        ReturnUrl ??= pending.ReturnUrl;
        var sid = MinimalSessionProvider.GenerateSessionId();
        var issue = new SessionIssueRequest(
            sid,
            pending.SessionMode,
            DescribeDevice(Request.Headers.UserAgent.ToString()),
            pending.Revision);
        var verified = await mfa.VerifyTotpChallengeAsync(
            pending.AccountId,
            pending.FirstFactorMethod,
            code,
            Origin,
            HttpContext.RequestAborted,
            issue);
        if (verified.IsError)
        {
            if (verified.FirstError == Domain.Common.Errors.Errors.Account.Restart)
            {
                PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
                return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
            }

            HasMfaEnrolled = true;
            return Failure(verified.FirstError);
        }

        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await WriteAccountCookieAsync(
            verified.Value.AccountId,
            sid,
            verified.Value.SecurityRevision,
            verified.Value.Amr,
            verified.Value.AuthenticatedAtUtc,
            verified.Value.CreatedSession!);
        if (pending.ReturnUrl == InvitationModel.PagePath)
        {
            return RedirectToPage(InvitationModel.PagePath);
        }
        return SafeReturnUrl is { } resume ? LocalRedirect(resume) : RedirectToPage("/Account/SignIn", new { complete = true });
    }

    public async Task<IActionResult> OnPostRecoveryAsync([FromForm] string recoveryCode)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        if (IsStepUp)
        {
            return await CompleteStepUpWithRecoveryAsync(recoveryCode);
        }

        var pending = PortalProtectedTokens.ReadPendingMfaSignIn(HttpContext, clock.GetUtcNow());
        if (pending is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        ReturnUrl ??= pending.ReturnUrl;
        var sid = MinimalSessionProvider.GenerateSessionId();
        var issue = new SessionIssueRequest(
            sid,
            pending.SessionMode,
            DescribeDevice(Request.Headers.UserAgent.ToString()),
            pending.Revision);
        var verified = await mfa.VerifyRecoveryCodeAsync(
            pending.AccountId,
            pending.FirstFactorMethod,
            recoveryCode,
            Origin,
            HttpContext.RequestAborted,
            issue);
        if (verified.IsError)
        {
            if (verified.FirstError == Domain.Common.Errors.Errors.Account.Restart)
            {
                PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
                return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
            }

            HasMfaEnrolled = true;
            return Failure(verified.FirstError);
        }

        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await WriteAccountCookieAsync(
            verified.Value.AccountId,
            sid,
            verified.Value.SecurityRevision,
            verified.Value.Amr,
            verified.Value.AuthenticatedAtUtc,
            verified.Value.CreatedSession!);
        if (pending.ReturnUrl == InvitationModel.PagePath)
        {
            return RedirectToPage(InvitationModel.PagePath);
        }
        return SafeReturnUrl is { } resume ? LocalRedirect(resume) : RedirectToPage("/Account/SignIn", new { complete = true });
    }

    public async Task<IActionResult> OnPostStepUpPasswordAsync([FromForm] string identifier, [FromForm] string password)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        var auth = await Accounts.SignInAsync(identifier, password, Origin, HttpContext.RequestAborted);
        if (auth.IsError || auth.Value.Actor != active.AccountId)
        {
            PopulateStepUpContext(active);
            return Failure(auth.IsError ? auth.FirstError : Domain.Common.Errors.Errors.Account.Invalid);
        }

        // Primary-only step-up MUST NOT carry forward stale second-factor assurance ("totp"/"mfa"/"recovery").
        return await CompleteStepUpAsync(active, ["password"], auth.Value.At);
    }

    public async Task<IActionResult> OnPostStepUpSendPhoneAsync()
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        PopulateStepUpContext(active);
        if (!Options.SmsEnabled || string.IsNullOrWhiteSpace(active.VerifiedPhone))
        {
            return Failure(Domain.Common.Errors.Errors.Account.Restart);
        }

        var started = await Accounts.RequestAsync(
            new ProofRequest(ProofPurpose.Phone, active.VerifiedPhone, Origin),
            HttpContext.RequestAborted);
        if (started.IsError)
        {
            return Failure(started.FirstError);
        }

        return RedirectToPage(
            "/Account/VerifyAdditional",
            new { mode = "stepup", target = Target, returnUrl = SafeReturnUrl, phoneChallengeId = started.Value });
    }

    public async Task<IActionResult> OnPostStepUpVerifyPhoneAsync([FromForm] Guid challengeId, [FromForm] string code)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        PopulateStepUpContext(active);
        StepUpPhoneChallengeId = challengeId;
        var verified = await Accounts.VerifyAsync(
            new Proof(challengeId, ProofPurpose.Phone, code),
            Origin,
            HttpContext.RequestAborted);
        if (verified.IsError || verified.Value.Actor != active.AccountId)
        {
            return Failure(verified.IsError ? verified.FirstError : Domain.Common.Errors.Errors.Account.Restart);
        }

        // Primary-only phone OTP step-up strips any stale second-factor assurance.
        return await CompleteStepUpAsync(active, ["Phone"], verified.Value.At);
    }

    public async Task<IActionResult> OnPostCancelAsync()
    {
        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await ResolveTrustedClientAsync(registry);
        if (GuidedMfa && CancelRedirectUrl is { } destination)
        {
            return Redirect(destination);
        }

        if (IsStepUp && PortalProtectedTokens.UnprotectStepUpTarget(HttpContext, Target, clock.GetUtcNow()) is { } target
            && Url.IsLocalUrl(target.ReturnPath))
        {
            var cancelDest = SafeReturnUrl is { } resume
                ? QueryHelpers.AddQueryString(target.ReturnPath, "returnUrl", resume)
                : target.ReturnPath;
            return LocalRedirect(cancelDest);
        }

        return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
    }

    private void PopulateStepUpContext(AuthenticatedCookieState active)
    {
        HasMfaEnrolled = active.TwoFactorEnabled;
        HasPassword = active.HasPassword;
        HasVerifiedPhone = Options.SmsEnabled && !string.IsNullOrWhiteSpace(active.VerifiedPhone);
        MaskedPhone = HasVerifiedPhone ? ContactMasker.MaskPhone(active.VerifiedPhone!) : null;
        var target = PortalProtectedTokens.UnprotectStepUpTarget(HttpContext, Target, clock.GetUtcNow());
        StepUpRequiresMfa = HasMfaEnrolled && (target?.RequiresMfa ?? true);
    }

    private async Task<IActionResult> CompleteStepUpWithTotpAsync(string code)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        var verified = await mfa.VerifyTotpChallengeAsync(
            active.AccountId,
            active.Amr.Count > 0 ? active.Amr[0] : "password",
            code,
            Origin,
            HttpContext.RequestAborted);
        if (verified.IsError)
        {
            PopulateStepUpContext(active);
            return Failure(verified.FirstError);
        }

        return await CompleteStepUpAsync(active, verified.Value.Amr, verified.Value.AuthenticatedAtUtc);
    }

    private async Task<IActionResult> CompleteStepUpWithRecoveryAsync(string recoveryCode)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl });
        }

        var verified = await mfa.VerifyRecoveryCodeAsync(
            active.AccountId,
            active.Amr.Count > 0 ? active.Amr[0] : "password",
            recoveryCode,
            Origin,
            HttpContext.RequestAborted);
        if (verified.IsError)
        {
            PopulateStepUpContext(active);
            return Failure(verified.FirstError);
        }

        return await CompleteStepUpAsync(active, verified.Value.Amr, verified.Value.AuthenticatedAtUtc);
    }

    private async Task<IActionResult> CompleteStepUpAsync(
        AuthenticatedCookieState active,
        string[] amr,
        DateTimeOffset nowUtc)
    {
        var upgraded = await sessions.UpgradeSessionAssuranceAsync(
            active.SessionId,
            active.AccountId,
            active.SecurityRevision,
            amr,
            HttpContext.RequestAborted);
        if (upgraded.IsError)
        {
            return Failure(upgraded.FirstError);
        }

        var cfg = PortalSettings;
        var session = new ProviderSessionRecord(
            active.SessionId,
            active.SessionMode,
            nowUtc,
            nowUtc.AddDays(cfg.RememberedIdleDays),
            nowUtc.AddHours(cfg.BrowserAbsoluteHours),
            amr);
        await WriteAccountCookieAsync(active.AccountId, active.SessionId, active.SecurityRevision, amr, nowUtc, session);
        RecordStepUp("verify", "accepted");

        var target = PortalProtectedTokens.UnprotectStepUpTarget(HttpContext, Target, nowUtc);
        if (target is not null && Url.IsLocalUrl(target.ReturnPath))
        {
            var destination = target.ReturnPath;
            if (SafeReturnUrl is { } resume)
            {
                destination = QueryHelpers.AddQueryString(destination, "returnUrl", resume);
            }

            if (!string.IsNullOrWhiteSpace(target.FocusElementId))
            {
                destination = QueryHelpers.AddQueryString(destination, "focus", target.FocusElementId);
            }

            return LocalRedirect(destination);
        }

        if (SafeReturnUrl is { } oidcResume)
        {
            return LocalRedirect(oidcResume);
        }

        return RedirectToPage("/Account/Security");
    }
}
