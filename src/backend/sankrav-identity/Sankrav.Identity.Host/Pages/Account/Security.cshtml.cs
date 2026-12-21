using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class SecurityModel(
    IAccountOperations accounts,
    IPortalOperations portal,
    IMfaOperations mfa,
    IOptions<AccountOptions> config,
    TimeProvider clock,
    IClientRegistryReader registry)
    : AccountPage(accounts, config.Value)
{
    public SecurityOverviewSnapshot? Overview { get; private set; }
    public MfaEnrollmentChallenge? PendingEnrollment { get; private set; }
    public string? ProtectedEnrollmentToken { get; private set; }
    public IReadOnlyList<string>? ShownOnceRecoveryCodes { get; private set; }
    public bool SignInAfterSetup { get; private set; }
    public string? StatusNotice { get; private set; }
    public string? ResumeAuthorization => SafeReturnUrl;

    public bool OfferLocalExport => GuidedMfa && !SharedDeviceMode && ValidatedSession is { SessionMode: not SessionModes.Shared };

    public async Task<IActionResult> OnGetAsync(
        DateTimeOffset? beforeTime = null,
        Guid? beforeId = null,
        string? notice = null,
        string? focus = null)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var active = ValidatedSession;
        if (active is null)
        {
            return GuidedMfa && SafeReturnUrl is { } resume
                ? LocalRedirect(resume)
                : RedirectToPage("/Account/SignIn");
        }

        if (GuidedMfa)
        {
            return active.TwoFactorEnabled ? LocalRedirect(SafeReturnUrl!) : BeginSetup(active);
        }

        StatusNotice = notice;
        ViewData["FocusTarget"] = focus;
        var loaded = await portal.GetSecurityOverviewAsync(active.AccountId, beforeTime, beforeId, HttpContext.RequestAborted);
        if (loaded.IsError)
        {
            return Failure(loaded.FirstError);
        }

        Overview = loaded.Value;
        RecordScreen("security");
        return Page();
    }

    public async Task<IActionResult> OnPostPasswordAsync([FromForm] string newPassword)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.ChangePassword, "/Account/Security", "security-new-password") is { } stepUp)
        {
            return stepUp;
        }

        var method = active.Amr.Any(m => string.Equals(m, "Phone", StringComparison.OrdinalIgnoreCase)) ? "Phone" : "password";
        var recent = new Application.Accounts.Authentication(
            active.AccountId,
            active.SecurityRevision,
            method,
            active.AuthTimeUtc,
            SessionId: active.SessionId);
        var result = await Accounts.SetPasswordAsync(recent, newPassword, HttpContext.RequestAborted);
        if (result.IsError)
        {
            await LoadOverviewAsync(active.AccountId);
            return Failure(result.FirstError);
        }

        await RefreshCookieOnlyAsync(active, active.SecurityRevision + 1);
        return RedirectToPage("/Account/Security", new { notice = "password_saved" });
    }

    public async Task<IActionResult> OnPostBeginMfaAsync()
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var active = ValidatedSession;
        if (active is null)
        {
            return GuidedMfa && SafeReturnUrl is { } resume
                ? LocalRedirect(resume)
                : RedirectToPage("/Account/SignIn");
        }

        return BeginSetup(active);
    }

    private IActionResult BeginSetup(AuthenticatedCookieState active)
    {
        if (RequireFreshProofOrRedirect(SensitiveOperation.EnrollAuthenticator, "/Account/Security", "mfa-begin-button") is { } stepUp)
        {
            return stepUp;
        }

        // HLD PM1: Begin authenticator enrollment costs 1 DB round trip total (validation read only).
        var label = active.MaskedIdentifier ?? active.DisplayName ?? "account";
        PendingEnrollment = mfa.BeginEnrollment(label, PortalSettings.AuthenticatorIssuer);
        ProtectedEnrollmentToken = PortalProtectedTokens.ProtectEnrollmentState(
            HttpContext,
            new PendingMfaEnroll(active.AccountId, active.SessionId, PendingEnrollment.SharedKeyBase32, clock.GetUtcNow().AddMinutes(15)),
            GuidedMfa ? SafeReturnUrl : null);
        if (!GuidedMfa)
        {
            ViewData["FocusTarget"] = "mfa-first-code";
        }
        return Page();
    }

    public async Task<IActionResult> OnPostConfirmMfaAsync(
        [FromForm] string enrollmentToken,
        [FromForm] string code,
        [FromForm] string? label)
    {
        var client = await ResolveTrustedClientAsync(registry);
        if (AdmissionRedirect(client) is { } blocked)
        {
            return blocked;
        }
        var active = ValidatedSession;
        if (active is null)
        {
            return GuidedMfa && SafeReturnUrl is { } resume
                ? LocalRedirect(resume)
                : RedirectToPage("/Account/SignIn");
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.EnrollAuthenticator, "/Account/Security", "mfa-begin-button") is { } stepUp)
        {
            return stepUp;
        }

        var pending = PortalProtectedTokens.UnprotectEnrollmentState(
            HttpContext, enrollmentToken, clock.GetUtcNow(), GuidedMfa ? SafeReturnUrl : null);
        if (pending is null || pending.AccountId != active.AccountId || pending.SessionId != active.SessionId)
        {
            if (!GuidedMfa)
            {
                await LoadOverviewAsync(active.AccountId);
            }
            return Failure(Errors.Account.Restart);
        }

        // Preserving no session revokes the setup session in the same write that enrolls the factor.
        SignInAfterSetup = GuidedMfa && client is { IsConfidential: true }
            && Options.SignInAfterGuidedSetupClients.Contains(client.ClientId, StringComparer.Ordinal);
        var confirmed = await mfa.ConfirmEnrollmentAsync(
            new ConfirmMfaEnrollmentRequest(
                active.AccountId,
                active.SecurityRevision,
                pending.SharedKeyBase32,
                code,
                label ?? "Authenticator app",
                SignInAfterSetup ? null : active.SessionId,
                BuildNoticeContext(active)),
            HttpContext.RequestAborted);
        if (confirmed.IsError)
        {
            var accountLabel = active.MaskedIdentifier ?? active.DisplayName ?? "account";
            var uri = TotpAlgorithm.BuildOtpAuthUri(PortalSettings.AuthenticatorIssuer, accountLabel, pending.SharedKeyBase32);
            PendingEnrollment = new MfaEnrollmentChallenge(
                pending.SharedKeyBase32,
                TotpAlgorithm.FormatKeyForDisplay(pending.SharedKeyBase32),
                uri,
                InlineQrSvgRenderer.RenderSvg(uri));
            ProtectedEnrollmentToken = enrollmentToken;
            return Failure(confirmed.FirstError);
        }

        if (SignInAfterSetup)
        {
            PortalProtectedTokens.ClearSignInState(HttpContext);
            await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        }
        else
        {
            var updatedAmr = active.Amr.Concat(["totp", "mfa"]).Distinct(StringComparer.Ordinal).ToArray();
            await RefreshCookieOnlyAsync(active, confirmed.Value.NewSecurityRevision, updatedAmr);
        }
        ShownOnceRecoveryCodes = confirmed.Value.RecoveryCodes;
        StatusNotice = "mfa_enrolled";
        return Page();
    }

    public async Task<IActionResult> OnPostRegenerateRecoveryAsync()
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.RegenerateRecoveryCodes, "/Account/Security", "mfa-regen-button") is { } stepUp)
        {
            return stepUp;
        }

        var result = await mfa.RegenerateRecoveryCodesAsync(
            active.AccountId,
            active.SecurityRevision,
            HttpContext.RequestAborted,
            active.SessionId);
        if (result.IsError)
        {
            await LoadOverviewAsync(active.AccountId);
            return Failure(result.FirstError);
        }

        await RefreshCookieOnlyAsync(active, result.Value.NewSecurityRevision);
        ShownOnceRecoveryCodes = result.Value.RecoveryCodes;
        StatusNotice = "recovery_regenerated";
        return Page();
    }

    public async Task<IActionResult> OnPostRemoveMfaAsync()
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.RemoveAuthenticator, "/Account/Security", "mfa-remove-button") is { } stepUp)
        {
            return stepUp;
        }

        var result = await mfa.RemoveAuthenticatorAsync(
            active.AccountId,
            active.SecurityRevision,
            HttpContext.RequestAborted,
            active.SessionId,
            BuildNoticeContext(active));
        if (result.IsError)
        {
            await LoadOverviewAsync(active.AccountId);
            return Failure(result.FirstError);
        }

        await RefreshCookieOnlyAsync(active, result.Value);
        return RedirectToPage("/Account/Security", new { notice = "mfa_removed" });
    }

    public async Task<IActionResult> OnPostRemoveMethodAsync([FromForm] string methodKind, [FromForm] Guid? contactId)
    {
        var active = ValidatedSession;
        if (active is null)
        {
            return RedirectToPage("/Account/SignIn");
        }

        if (RequireFreshProofOrRedirect(SensitiveOperation.RemoveSignInMethod, "/Account/Security", "methods-heading") is { } stepUp)
        {
            return stepUp;
        }

        var result = await portal.RemoveSignInMethodAsync(
            new RemoveMethodCommand(active.AccountId, active.SecurityRevision, methodKind, contactId, active.SessionId),
            HttpContext.RequestAborted);
        if (result.IsError)
        {
            await LoadOverviewAsync(active.AccountId);
            return Failure(result.FirstError);
        }

        await RefreshCookieOnlyAsync(active, result.Value);
        return RedirectToPage("/Account/Security", new { notice = "method_removed" });
    }

    private async Task LoadOverviewAsync(Guid accountId)
    {
        var loaded = await portal.GetSecurityOverviewAsync(accountId, null, null, HttpContext.RequestAborted);
        Overview = loaded.IsError ? null : loaded.Value;
    }

    private async Task RefreshCookieOnlyAsync(
        AuthenticatedCookieState active,
        long newRevision,
        string[]? amrOverride = null)
    {
        var amr = amrOverride ?? [.. active.Amr];
        var now = clock.GetUtcNow();
        var session = new ProviderSessionRecord(
            active.SessionId,
            active.SessionMode,
            active.AuthTimeUtc,
            now.AddDays(PortalSettings.RememberedIdleDays),
            now.AddHours(PortalSettings.BrowserAbsoluteHours),
            amr);
        await WriteAccountCookieAsync(active.AccountId, active.SessionId, newRevision, amr, active.AuthTimeUtc, session);
    }
}
