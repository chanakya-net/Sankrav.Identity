using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Invitations;
using Sankrav.Identity.Infrastructure.Middleware;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class InvitationModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> options,
    InvitationJourney invitations,
    InvitationRegistration registration,
    IMfaOperations mfa,
    TimeProvider clock)
    : AccountPage(accounts, options.Value)
{
    internal const string PagePath = "/Account/Invitation";
    private readonly DateTimeOffset _now = clock.GetUtcNow();
    private InvitationInteraction? _interaction;
    private CancellationToken Abort => HttpContext.RequestAborted;
    private ISessionService Sessions => HttpContext.RequestServices.GetRequiredService<ISessionService>();

    public Guid Correlation => _interaction?.Correlation ?? Guid.Empty;
    public InvitationPageInfo? Offer { get; private set; }
    public MfaEnrollmentChallenge? Enrollment { get; private set; }
    public IReadOnlyList<string>? RecoveryCodes { get; private set; }
    public bool Resent { get; private set; }
    public bool SignedIn => ValidatedSession != null;
    public bool Matching => ValidatedSession is { } active && Matches(active);
    public bool NeedsSetup => ValidatedSession is { TwoFactorEnabled: false } && Matching;
    public bool ShowSignIn { get; private set; }
    public bool ResetSent { get; private set; }
    public bool ShowPasskey { get; private set; }
    public bool Reconfirm => ValidatedSession is { } active && active.AccountId == Offer?.Owner
        && active.SessionMode != SessionModes.Shared && active.EmailVerified && !Matching;

    private DateTimeOffset Deadline(DateTimeOffset until) => until < Offer!.Expires ? until : Offer.Expires;

    public async Task<IActionResult> OnGetAsync()
    {
        RecordScreen("invitation");
        if (await LoadAsync() && _interaction is { Key: not null } setup)
        {
            if (CanEnroll(setup))
            {
                DisplaySetup(setup.Key);
            }
            else
            {
                // A sign-out in another tab must not leave the new form bound to the old session's setup.
                _interaction = new InvitationInteraction(setup.Ticket, setup.Until);
                _interaction.Save(HttpContext);
            }
        }
        return Page();
    }

    public async Task<IActionResult> OnPostOpenAsync([FromForm] string? ticket)
    {
        if (!Fields("ticket"))
        {
            return BadRequest();
        }
        if (ticket is not { Length: 80 } || await invitations.InspectAsync(ticket, Abort) is not { } offer)
        {
            InvitationInteraction.Clear(HttpContext);
            return Page();
        }

        Offer = offer;
        var prior = InvitationInteraction.Read(HttpContext, _now);
        var formUntil = Deadline(_now.AddMinutes(15));
        var interaction = prior?.Ticket == ticket
            ? prior with
            {
                Correlation = Guid.NewGuid(),
                // Reopening the email renews a form, never the proof authorizing MFA enrollment.
                Until = prior.Key == null ? formUntil : prior.Until,
            }
            : new InvitationInteraction(ticket, formUntil);
        interaction.Save(HttpContext);
        return RedirectToPage(PagePath);
    }

    public async Task<IActionResult> OnPostRegisterAsync(
        [FromForm] string? name,
        [FromForm] string? language,
        [FromForm] bool accepted,
        [FromForm] string? password,
        [FromForm] string? code)
    {
        if (!Fields("name", "language", "accepted", "password", "code")
            || !await LoadAsync() || SignedIn || _interaction!.Key != null)
        {
            return BadRequest();
        }

        if (Offer!.RegistrationComplete)
        {
            return Failure(Errors.Account.Restart);
        }
        var locale = Localizer.IsSupported(language) ? Localizer.Negotiate(language, null, null) : CurrentLocale;
        var profile = new Registration(name ?? "", locale, accepted);
        var input = await registration.PrepareAsync(profile, password ?? "", Abort);
        if (input.IsError)
        {
            return Failure(input.FirstError);
        }

        var result = await invitations.RegisterAsync(_interaction.Ticket, code?.Trim() ?? "", input.Value, Origin, Abort);
        if (result.IsError)
        {
            if (result.FirstError == Errors.Account.Invalid || result.FirstError == Errors.Account.Review)
            {
                ModelState.Clear();
                ModelState.AddModelError("", T("invitation.check"));
                return Page();
            }
            return Failure(result.FirstError);
        }
        return BeginSetup(result.Value.Actor, result.Value.Revision);
    }

    public async Task<IActionResult> OnPostLoginAsync([FromForm] string? password)
    {
        if (!Fields("password") || !await LoadAsync() || SignedIn || _interaction!.Key != null)
        {
            return BadRequest();
        }
        ShowSignIn = true;
        var result = await Accounts.SignInAsync(Offer!.Email, password ?? "", Origin, Abort);
        if (result.IsError)
        {
            return Failure(result.FirstError);
        }
        if (Offer.Owner != result.Value.Actor)
        {
            return Failure(Errors.Account.Restart);
        }
        if (!result.Value.RequiresSecondFactor)
        {
            return BeginSetup(result.Value.Actor, result.Value.Revision);
        }
        (_interaction with { Until = Deadline(_now.AddMinutes(15)), PreferLogin = true }).Save(HttpContext);
        return ChallengeInvitedAccount(result.Value, _now);
    }

    public async Task<IActionResult> OnPostForgotAsync()
    {
        if (!Fields() || !await LoadAsync() || SignedIn || _interaction!.Key != null)
        {
            return BadRequest();
        }
        ShowSignIn = true;
        var request = new ProofRequest(ProofPurpose.Reset, Offer!.Email, Origin);
        var recovery = await Accounts.RequestAsync(request, Abort);
        if (recovery.IsError)
        {
            return Failure(recovery.FirstError);
        }
        var resume = new InvitationInteraction(_interaction.Ticket, Deadline(_now.AddMinutes(Options.ResetMinutes)))
        {
            PreferLogin = true,
        };
        resume.Save(HttpContext);
        resume.RememberReset(HttpContext, recovery.Value);
        _interaction = resume;
        ResetSent = true;
        return Page();
    }

    public async Task<IActionResult> OnPostBeginAsync()
    {
        if (!Fields() || !await LoadAsync() || !NeedsSetup || ValidatedSession is not { } active)
        {
            return BadRequest();
        }
        return BeginSetup(active.AccountId, active.SecurityRevision, active.SessionId);
    }

    private RedirectToPageResult BeginSetup(Guid actor, long revision, string? session = null)
    {
        var challenge = mfa.BeginEnrollment(Offer!.MaskedEmail, PortalSettings.AuthenticatorIssuer);
        var policy = FreshProofPolicy.ForOperation(SensitiveOperation.EnrollAuthenticator, PortalSettings.RecentAuthenticationSeconds);
        var proofTime = ValidatedSession?.AuthTimeUtc ?? _now;
        var until = proofTime + policy.MaxAge;
        var limit = _now.AddMinutes(15);
        var state = new InvitationInteraction(
            _interaction!.Ticket,
            Deadline(until < limit ? until : limit),
            actor,
            revision,
            challenge.SharedKeyBase32,
            session);
        state.Save(HttpContext);
        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        return RedirectToPage(PagePath);
    }

    private void DisplaySetup(string key)
    {
        var uri = TotpAlgorithm.BuildOtpAuthUri(
            PortalSettings.AuthenticatorIssuer,
            Offer!.MaskedEmail,
            key,
            PortalSettings.TotpDigits,
            PortalSettings.TotpStepSeconds);
        Enrollment = new MfaEnrollmentChallenge(key, TotpAlgorithm.FormatKeyForDisplay(key), uri, InlineQrSvgRenderer.RenderSvg(uri));
        ViewData["FocusTarget"] = "mfa-first-code";
    }

    private bool CanEnroll(InvitationInteraction setup) =>
        setup.Actor.HasValue && setup.Actor == Offer!.Owner
        && (ValidatedSession is not { } active
            ? setup.Session == null
            : NeedsSetup && setup.Session == active.SessionId && setup.Revision == active.SecurityRevision);

    public async Task<IActionResult> OnPostConfirmAsync([FromForm] string? code)
    {
        if (!Fields("code") || !await LoadAsync()
            || _interaction is not { Actor: Guid actor, Key: not null } setup || !CanEnroll(setup))
        {
            return BadRequest();
        }
        var result = await mfa.ConfirmEnrollmentAsync(
            new ConfirmMfaEnrollmentRequest(actor, setup.Revision, setup.Key, code ?? "", "Authenticator app", setup.Session),
            Abort);
        if (result.IsError)
        {
            if (result.FirstError == Errors.Portal.InvalidMfaCode || result.FirstError == Errors.Account.Unavailable)
            {
                DisplaySetup(setup.Key);
            }
            else
            {
                // The old enrollment key cannot be used after a revision change or a concurrent enrollment.
                _interaction = new InvitationInteraction(setup.Ticket, setup.Until);
                _interaction.Save(HttpContext);
                ShowSignIn = true;
            }
            return Failure(result.FirstError);
        }

        RecoveryCodes = result.Value.RecoveryCodes;
        var revision = result.Value.NewSecurityRevision;
        _interaction = new InvitationInteraction(setup.Ticket, Deadline(_now.AddMinutes(15))) { PreferLogin = true };
        _interaction.Save(HttpContext);
        if (ValidatedSession is { } active)
        {
            var methods = active.Amr.Concat(["totp", "mfa"]).Distinct(StringComparer.Ordinal).ToArray();
            var updated = new ProviderSessionRecord(
                active.SessionId,
                active.SessionMode,
                _now,
                _now.AddDays(PortalSettings.RememberedIdleDays),
                _now.AddHours(PortalSettings.BrowserAbsoluteHours),
                methods);
            HttpContext.User = await WriteAccountCookieAsync(actor, active.SessionId, revision, methods, _now, updated);
        }
        else
        {
            // No provider session or general login cookie exists during the signup and setup steps.
            var sid = MinimalSessionProvider.GenerateSessionId();
            string[] methods = ["password", "totp", "mfa"];
            var created = await Sessions.CreateSessionAsync(
                new CreateSessionCommand(actor, sid, revision, methods, SessionModes.Browser, DescribeDevice(Request.Headers.UserAgent)),
                Abort);
            if (created.IsError)
            {
                return Failure(created.FirstError);
            }
            HttpContext.User = await WriteAccountCookieAsync(actor, sid, revision, methods, created.Value.AuthTimeUtc, created.Value);
        }
        HttpContext.Items[SecurityHeadersMiddleware.OidcFormActionOriginItemKey] = Offer!.ReturnOrigin;
        return Page();
    }

    public async Task<IActionResult> OnPostContinueAsync()
    {
        if (!Fields() || !await LoadAsync() || ValidatedSession is not { } active || !Matches(active)
            || !active.TwoFactorEnabled || !AuthorizationInteractionPolicy.HasMfa(active.Amr))
        {
            return RedirectToPage(PagePath);
        }
        var link = await invitations.FinishAsync(_interaction!.Ticket, active, Abort);
        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
            || uri.UserInfo.Length != 0 || uri.GetLeftPart(UriPartial.Authority) != Offer!.ReturnOrigin)
        {
            return Failure(Errors.Account.Restart);
        }
        HttpContext.Items[SecurityHeadersMiddleware.OidcFormActionOriginItemKey] = uri.GetLeftPart(UriPartial.Authority);
        InvitationInteraction.Clear(HttpContext);
        return Redirect(uri.AbsoluteUri);
    }

    public async Task<IActionResult> OnPostSwitchAsync()
    {
        if (!Fields() || !await LoadAsync() || ValidatedSession is not { } active)
        {
            return BadRequest();
        }
        var ended = await Sessions.SignOutSessionAsync(active.AccountId, active.SessionId, "switch_account", Abort);
        if (ended.IsError)
        {
            return Failure(ended.FirstError);
        }
        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        PortalProtectedTokens.ClearResendState(HttpContext);
        await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        var next = new InvitationInteraction(_interaction!.Ticket, Deadline(_now.AddMinutes(15))) { PreferLogin = Reconfirm };
        next.Save(HttpContext);
        return RedirectToPage(PagePath);
    }

    public async Task<IActionResult> OnPostResendAsync()
    {
        if (!Fields() || !await LoadAsync() || SignedIn || _interaction!.Key != null)
        {
            return BadRequest();
        }
        if (!await invitations.ResendAsync(_interaction.Ticket, Origin, Abort))
        {
            return Failure(Errors.Account.Unavailable);
        }
        InvitationInteraction.Clear(HttpContext);
        Offer = null;
        Resent = true;
        return Page();
    }

    public IActionResult OnPostCancel()
    {
        if (!Fields() || !MatchesForm(InvitationInteraction.Read(HttpContext, _now)))
        {
            return BadRequest();
        }
        InvitationInteraction.Clear(HttpContext);
        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        return RedirectToPage("/Account/SignIn");
    }

    private bool Matches(AuthenticatedCookieState active) =>
        active.AccountId == Offer?.Owner && active.SessionMode != SessionModes.Shared && active.EmailVerified
        && active.AuthTimeUtc > _now.AddMinutes(-5) && active.AuthTimeUtc <= _now.AddSeconds(60)
        && (!active.TwoFactorEnabled || AuthorizationInteractionPolicy.HasMfa(active.Amr));

    private bool Fields(params string[] allowed) =>
        Request.Query.Keys.All(k => k is "handler" or "lang")
        && Request.Form.All(field => field.Value.Count == 1
            && (field.Key is "__RequestVerificationToken" or "correlation" || allowed.Contains(field.Key)));

    private bool MatchesForm(InvitationInteraction? interaction) =>
        interaction != null && Guid.TryParseExact(Request.Form["correlation"], "D", out var id) && id == interaction.Correlation;

    private async Task<bool> LoadAsync()
    {
        _interaction = InvitationInteraction.Read(HttpContext, _now);
        if (_interaction == null || HttpMethods.IsPost(Request.Method) && !MatchesForm(_interaction))
        {
            return false;
        }
        Offer = await invitations.InspectAsync(_interaction.Ticket, Abort);
        if (Offer != null && !SignedIn)
        {
            ShowSignIn = _interaction.PreferLogin || Offer.RegistrationComplete;
            ShowPasskey = await PasskeysModel.LoginAvailableAsync(HttpContext);
        }
        if (Offer != null && Matching && !NeedsSetup)
        {
            // Browsers check redirects against the policy of the page containing the submitted form.
            HttpContext.Items[SecurityHeadersMiddleware.OidcFormActionOriginItemKey] = Offer.ReturnOrigin;
        }
        return Offer != null;
    }
}
