using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Cases;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class RecoveryEnrollmentModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    CustomerCases cases,
    IMfaOperations mfa,
    TimeProvider clock) : AccountPage(accounts, config.Value)
{
    public MfaEnrollmentChallenge? Enrollment { get; private set; }
    public bool AllowRecoverySetupExport { get; private set; }
    public string? EnrollmentToken { get; private set; }
    public IReadOnlyList<string> RecoveryCodes { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync()
    {
        return await EligiblePendingAsync() is null ? RedirectToPage("/Account/LostFactor") : Page();
    }

    public async Task<IActionResult> OnPostBeginAsync()
    {
        var pending = await EligiblePendingAsync();
        if (pending is null)
        {
            return RedirectToPage("/Account/LostFactor");
        }
        Enrollment = mfa.BeginEnrollment("Sankrav", PortalSettings.AuthenticatorIssuer);
        EnrollmentToken = PortalProtectedTokens.ProtectEnrollmentState(
            HttpContext,
            new PendingMfaEnroll(pending.AccountId, Binding(pending), Enrollment.SharedKeyBase32, pending.ExpiresAtUtc));
        return Page();
    }

    public async Task<IActionResult> OnPostConfirmAsync(string enrollmentToken, string code)
    {
        var pending = await EligiblePendingAsync();
        var enrollment = PortalProtectedTokens.UnprotectEnrollmentState(HttpContext, enrollmentToken, clock.GetUtcNow());
        if (pending is null || enrollment is null || enrollment.AccountId != pending.AccountId
            || enrollment.SessionId != Binding(pending))
        {
            return RedirectToPage("/Account/SignIn");
        }
        var result = await mfa.ConfirmEnrollmentAsync(
            new ConfirmMfaEnrollmentRequest(pending.AccountId, pending.Revision, enrollment.SharedKeyBase32, code, "Authenticator app"),
            HttpContext.RequestAborted);
        if (result.IsError)
        {
            var uri = TotpAlgorithm.BuildOtpAuthUri(PortalSettings.AuthenticatorIssuer, "Sankrav", enrollment.SharedKeyBase32);
            Enrollment = new MfaEnrollmentChallenge(
                enrollment.SharedKeyBase32, TotpAlgorithm.FormatKeyForDisplay(enrollment.SharedKeyBase32),
                uri, InlineQrSvgRenderer.RenderSvg(uri));
            EnrollmentToken = enrollmentToken;
            return Failure(result.FirstError);
        }
        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        RecoveryCodes = result.Value.RecoveryCodes;
        return Page();
    }

    private async Task<PendingMfaSignIn?> EligiblePendingAsync()
    {
        var pending = PortalProtectedTokens.ReadPendingMfaSignIn(HttpContext, clock.GetUtcNow());
        AllowRecoverySetupExport = pending is { SessionMode: not SessionModes.Shared }
            && !SharedDeviceMode && ValidatedSession?.SessionMode != SessionModes.Shared;
        return pending is not null
            && await cases.RequiresRecoveryEnrollmentAsync(pending.AccountId, pending.Revision, HttpContext.RequestAborted)
            ? pending : null;
    }

    private static string Binding(PendingMfaSignIn pending) => FormattableString.Invariant(
        $"recovery-{pending.Revision}-{pending.ExpiresAtUtc.ToUnixTimeSeconds()}");
}
