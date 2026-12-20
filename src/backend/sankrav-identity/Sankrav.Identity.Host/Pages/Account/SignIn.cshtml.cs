using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class SignInModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IClientRegistryReader registry,
    ISessionService sessions)
    : AccountPage(accounts, config.Value)
{
    public bool ShowPasskey { get; private set; }
    public bool SignedIn { get; private set; }
    public string? LoginHint { get; private set; }
    public bool ContactRequired { get; private set; }
    public bool SignedOutAll { get; private set; }
    public string? SignedOutAllPending { get; private set; }

    public async Task<IActionResult> OnGetAsync(
        bool complete,
        [FromQuery(Name = "login_hint")] string? loginHint = null,
        [FromQuery(Name = "contact_required")] bool contactRequired = false,
        [FromQuery(Name = "shared")] bool shared = false,
        [FromQuery(Name = "signedOutAll")] bool signedOutAll = false,
        [FromQuery(Name = "pending")] string? pending = null)
    {
        SharedDeviceMode = shared;
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        if (SharedDeviceMode)
        {
            Authentication.PortalProtectedTokens.ClearResendState(HttpContext);
            Authentication.PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        }

        var settings = HttpContext.RequestServices.GetRequiredService<IConfiguration>();
        if (!SharedDeviceMode && settings.GetValue<bool>("PasskeyPilot:Visible") && settings.GetValue<bool>("PasskeyPilot:Authenticate"))
        {
            var database = HttpContext.RequestServices.GetRequiredService<Npgsql.NpgsqlDataSource>();
            await using var cmd = database.CreateCommand("SELECT enabled FROM identity_feature_switches WHERE name='passkeys'");
            ShowPasskey = await cmd.ExecuteScalarAsync(HttpContext.RequestAborted) is true;
        }
        SignedIn = complete && ValidatedSession is not null && !SharedDeviceMode;
        // Never prefill or reveal a previous person's identity in shared-device mode.
        LoginHint = SharedDeviceMode || string.IsNullOrWhiteSpace(loginHint) ? null : loginHint.Trim();
        ContactRequired = contactRequired;
        SignedOutAll = signedOutAll;
        // Never reflect arbitrary query text; resolve client IDs strictly against the trusted registry.
        SignedOutAllPending = signedOutAll
            ? await Oidc.OidcReauthChallenge.ResolveTrustedClientNamesAsync(registry, pending, HttpContext.RequestAborted)
            : null;
        RecordScreen("sign_in");
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(
        [FromForm] string identifier,
        [FromForm] string password,
        [FromForm] bool remember = false,
        [FromForm] bool sharedDevice = false)
    {
        SharedDeviceMode = sharedDevice;
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var mode = SharedDeviceMode ? SessionModes.Shared
            : remember ? SessionModes.Remembered : SessionModes.Browser;
        var result = await Accounts.SignInAsync(identifier, password, Origin, HttpContext.RequestAborted);
        if (result.IsError)
        {
            RecordScreen("sign_in", "error");
            return Failure(result.FirstError);
        }

        RecordScreen("sign_in", result.Value.RequiresSecondFactor ? "mfa_required" : "success");
        return await CompleteAsync(result.Value, mode);
    }

    public async Task<IActionResult> OnPostCodeAsync(
        [FromForm] string phone,
        [FromForm] bool remember = false,
        [FromForm] bool sharedDevice = false)
    {
        SharedDeviceMode = sharedDevice;
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var mode = SharedDeviceMode ? SessionModes.Shared
            : remember ? SessionModes.Remembered : SessionModes.Browser;
        var masked = ContactMasker.Mask("phone", phone);
        return await StartAsync(new ProofRequest(ProofPurpose.Phone, phone, Origin), masked, mode);
    }

    public async Task<IActionResult> OnPostResetAsync([FromForm] string destination)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        return await StartAsync(new ProofRequest(ProofPurpose.Reset, destination, Origin), ContactMasker.Mask("email", destination));
    }

    public async Task<IActionResult> OnPostSwitchAsync()
    {
        if (ValidatedSession is { } active)
        {
            _ = await sessions.SignOutSessionAsync(active.AccountId, active.SessionId, "switch_account", HttpContext.RequestAborted);
        }

        Authentication.PortalProtectedTokens.ClearResendState(HttpContext);
        Authentication.PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        return RedirectToPage("/Account/SignIn", new { returnUrl = SafeReturnUrl, shared = SharedDeviceMode ? "true" : null });
    }
}
