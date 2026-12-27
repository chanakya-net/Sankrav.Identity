using System.Globalization;
using System.Security.Claims;
using ErrorOr;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Middleware;
using Sankrav.Identity.Host.Oidc;
using Sankrav.Identity.Infrastructure.Middleware;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Host.Pages.Account;

public abstract class AccountPage(IAccountOperations accounts, AccountOptions options) : PageModel
{
    protected IAccountOperations Accounts => accounts;
    public AccountOptions Options => options;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    public string? ProductDisplayName { get; protected set; }
    public string? CancelRedirectUrl { get; protected set; }
    public bool GuidedMfa { get; private set; }
    public bool BoundEnrollment { get; private set; }
    public bool CanCopySetupKey => !SharedDeviceMode && ValidatedSession is { SessionMode: not SessionModes.Shared };
    public bool SharedDeviceMode { get; protected set; }

    public AuthenticatedCookieState? ValidatedSession =>
        HttpContext.Items.TryGetValue(AccountCookie.ValidatedStateKey, out var raw)
            ? raw as AuthenticatedCookieState
            : null;

    public string CurrentLocale =>
        HttpContext.Items.TryGetValue(PortalLocalizationMiddleware.LocaleItemKey, out var raw) && raw is string loc
            ? loc
            : "en-IN";

    protected IPortalLocalizer Localizer => HttpContext.RequestServices.GetRequiredService<IPortalLocalizer>();
    protected PortalOptions PortalSettings => HttpContext.RequestServices
        .GetRequiredService<Microsoft.Extensions.Options.IOptions<PortalOptions>>().Value;

    public string T(string key) => Localizer.GetString(CurrentLocale, key);
    public string TF(string key, params object[] args) => Localizer.Format(CurrentLocale, key, args);

    protected RequestOrigin Origin
    {
        get
        {
            var address = HttpContext.Connection.RemoteIpAddress;
            var ip = address?.MapToIPv6().GetAddressBytes();
            var length = address?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                || address?.IsIPv4MappedToIPv6 == true ? 15 : 8;
            return new RequestOrigin("accounts", ip is null ? "local" : Convert.ToHexString(ip.AsSpan(0, length)));
        }
    }

    protected bool RequireSignInAfterSetup { get; private set; }

    protected bool IsAllowedAuthorizeReturnUrl(string? candidate) =>
        !string.IsNullOrWhiteSpace(candidate)
        && Url.IsLocalUrl(candidate)
        && (candidate == "/connect/authorize" || candidate.StartsWith("/connect/authorize?", StringComparison.Ordinal));

    protected string? SafeReturnUrl => IsAllowedAuthorizeReturnUrl(ReturnUrl) ? ReturnUrl : null;

    protected async Task<ClientRegistration?> ResolveTrustedClientAsync(
        IClientRegistryReader registry,
        string cancelErrorCode = "access_denied")
    {
        ArgumentNullException.ThrowIfNull(registry);
        var safe = SafeReturnUrl;
        if (safe is null)
        {
            return null;
        }

        var queryIndex = safe.IndexOf('?', StringComparison.Ordinal);
        if (queryIndex < 0 || queryIndex >= safe.Length - 1)
        {
            return null;
        }

        var parsed = QueryHelpers.ParseQuery(safe[queryIndex..]);
        var clientId = parsed.TryGetValue("client_id", out var clientValues) ? clientValues.FirstOrDefault() : null;
        if (string.IsNullOrWhiteSpace(clientId))
        {
            return null;
        }

        var admission = await registry.FindForAdmissionAsync(clientId, HttpContext.RequestAborted);
        if (admission is not { EmergencyStop: false, Registration.Disabled: false })
        {
            return null;
        }

        var client = admission.Registration;
        ProductDisplayName = client.DisplayName;
        if (client.SharedDeviceDefault
            || (parsed.TryGetValue("shared_device", out var sharedValues)
                && string.Equals(sharedValues.FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase)))
        {
            SharedDeviceMode = true;
        }

        // Allow Chromium form-action redirect chain ONLY to the exact registered redirect_uri origin.
        var redirectUri = parsed.TryGetValue("redirect_uri", out var redirectValues) ? redirectValues.FirstOrDefault() : null;
        if (!string.IsNullOrWhiteSpace(redirectUri)
            && client.HasRedirectUri(redirectUri)
            && Uri.TryCreate(redirectUri, UriKind.Absolute, out var targetUri))
        {
            HttpContext.Items[SecurityHeadersMiddleware.OidcFormActionOriginItemKey] =
                targetUri.GetLeftPart(UriPartial.Authority);
            var state = parsed.TryGetValue("state", out var stateValues) ? stateValues.FirstOrDefault() : null;
            GuidedMfa = OidcReauthChallenge.Guided(parsed);
            BoundEnrollment = client.IsConfidential && admission.BoundEnrollment;
            RequireSignInAfterSetup = client.IsConfidential && admission.SignInAfterSetup;
            CancelRedirectUrl = OidcReauthChallenge.BuildSafeCancelRedirectUrl(
                client, redirectUri, state, OidcReauthChallenge.PinnedIssuer(HttpContext), cancelErrorCode);
        }

        return client;
    }

    protected IActionResult? AdmissionRedirect(ClientRegistration? client) =>
        client is null && SafeReturnUrl is { } resume ? LocalRedirect(resume) : null;

    protected async Task<string?> ResolveTrustedClientContextAsync(IClientRegistryReader registry)
    {
        var client = await ResolveTrustedClientAsync(registry);
        return client?.DisplayName;
    }

    protected (string? ClientId, string? State) ExtractAuthorizeClientAndState()
    {
        var safe = SafeReturnUrl;
        if (safe is null)
        {
            return (null, null);
        }

        var queryIndex = safe.IndexOf('?', StringComparison.Ordinal);
        if (queryIndex < 0 || queryIndex >= safe.Length - 1)
        {
            return (null, null);
        }

        var parsed = QueryHelpers.ParseQuery(safe[queryIndex..]);
        var clientId = parsed.TryGetValue("client_id", out var cv) ? cv.FirstOrDefault() : null;
        var state = parsed.TryGetValue("state", out var sv) ? sv.FirstOrDefault() : null;
        return (clientId, state);
    }

    protected IActionResult Failure(Error error)
    {
        if (error == Errors.Account.Unavailable)
        {
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            Response.Headers.RetryAfter = options.CooldownSeconds.ToString(CultureInfo.InvariantCulture);
        }

        ModelState.Clear();
        var effective = error == Errors.Account.Review ? Errors.Account.Restart : error;
        ModelState.AddModelError(string.Empty, LocalizeError(effective));
        return Page();
    }

    protected string LocalizeError(Error error)
    {
        if (error.Metadata is not null
            && error.Metadata.TryGetValue("lockoutUntil", out var untilObj)
            && untilObj is string until)
        {
            return Localizer.Format(CurrentLocale, "err.Portal.MfaLockedOutUntil", until);
        }

        var key = "err." + error.Code;
        var localized = Localizer.GetString(CurrentLocale, key);
        return string.Equals(localized, key, StringComparison.Ordinal) ? error.Description : localized;
    }

    protected static MfaNoticeContext? BuildNoticeContext(AuthenticatedCookieState active)
    {
        ArgumentNullException.ThrowIfNull(active);
        var list = new List<NoticeRecipient>(2);
        if (!string.IsNullOrWhiteSpace(active.VerifiedEmail))
        {
            list.Add(new NoticeRecipient("email", active.VerifiedEmail));
        }

        if (!string.IsNullOrWhiteSpace(active.VerifiedPhone))
        {
            list.Add(new NoticeRecipient("phone", active.VerifiedPhone));
        }

        return list.Count == 0 ? null : new MfaNoticeContext(active.AccountLanguage ?? "en-IN", list);
    }

    protected async Task<IActionResult> StartAsync(
        ProofRequest request,
        string? maskedDestination = null,
        string sessionMode = SessionModes.Browser)
    {
        ArgumentNullException.ThrowIfNull(request);
        var result = await accounts.RequestAsync(request, HttpContext.RequestAborted);
        if (result.IsError)
        {
            return Failure(result.FirstError);
        }

        var normalizedMode = SharedDeviceMode ? SessionModes.Shared : SessionModes.Normalize(sessionMode);
        if (request.BrowserBinding is { } binding && SafeReturnUrl is { } resume)
        {
            var mask = normalizedMode == SessionModes.Shared || maskedDestination == request.Destination.Trim() ? null : maskedDestination;
            PortalProtectedTokens.SetRegistration(HttpContext, result.Value, resume, binding, options.CodeSeconds, mask);
        }

        if (normalizedMode == SessionModes.Shared || request.BrowserBinding != null)
        {
            PortalProtectedTokens.ClearResendState(HttpContext);
        }
        else if (request.Purpose is ProofPurpose.Phone or ProofPurpose.Reset or ProofPurpose.Change)
        {
            var clock = HttpContext.RequestServices.GetRequiredService<TimeProvider>();
            var reg = request.Purpose == ProofPurpose.Phone && request.Registration is { Accepted: true }
                ? request.Registration
                : null;
            PortalProtectedTokens.SetResendState(
                HttpContext,
                new PendingResendState(
                    request.Purpose.ToString(),
                    request.Destination,
                    maskedDestination,
                    normalizedMode,
                    clock.GetUtcNow().AddMinutes(15),
                    reg?.Name,
                    reg?.Language));
        }
        else if (request.Purpose == ProofPurpose.Enrollment && !string.IsNullOrWhiteSpace(maskedDestination))
        {
            // Store only the masked address (never the password or raw email) so Verify displays where the code was sent.
            var clock = HttpContext.RequestServices.GetRequiredService<TimeProvider>();
            PortalProtectedTokens.SetResendState(
                HttpContext,
                new PendingResendState(
                    request.Purpose.ToString(),
                    string.Empty,
                    maskedDestination,
                    normalizedMode,
                    clock.GetUtcNow().AddMinutes(15)));
        }

        return RedirectToPage(
            "Verify",
            new
            {
                id = result.Value,
                purpose = request.Purpose,
                returnUrl = SafeReturnUrl,
                mode = normalizedMode == SessionModes.Browser ? null : normalizedMode,
            });
    }

    protected RedirectToPageResult ChallengeInvitedAccount(Application.Accounts.Authentication auth, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(auth);
        PortalProtectedTokens.SetPendingMfaSignIn(
            HttpContext,
            new PendingMfaSignIn(
                auth.Actor,
                auth.Revision,
                auth.Method,
                SessionModes.Browser,
                InvitationModel.PagePath,
                now.AddMinutes(10)));
        return RedirectToPage("/Account/VerifyAdditional");
    }

    protected async Task<IActionResult> CompleteAsync(
        Application.Accounts.Authentication auth,
        string sessionMode = SessionModes.Browser)
    {
        ArgumentNullException.ThrowIfNull(auth);
        var clock = HttpContext.RequestServices.GetRequiredService<TimeProvider>();
        var effectiveMode = SharedDeviceMode ? SessionModes.Shared : SessionModes.Normalize(sessionMode);

        if (auth.RequiresSecondFactor)
        {
            PortalProtectedTokens.SetPendingMfaSignIn(
                HttpContext,
                new PendingMfaSignIn(
                    auth.Actor,
                    auth.Revision,
                    auth.Method,
                    effectiveMode,
                    SafeReturnUrl,
                    clock.GetUtcNow().AddMinutes(10)));
            return RedirectToPage("/Account/VerifyAdditional", new { returnUrl = SafeReturnUrl });
        }

        return await IssueSessionCookieAndRedirectAsync(
            auth.Actor,
            auth.Revision,
            [auth.Method],
            effectiveMode);
    }

    protected async Task<IActionResult> IssueSessionCookieAndRedirectAsync(
        Guid actor,
        long revision,
        IReadOnlyList<string> amr,
        string sessionMode)
    {
        var sessions = HttpContext.RequestServices.GetRequiredService<ISessionService>();
        var effectiveMode = SharedDeviceMode ? SessionModes.Shared : SessionModes.Normalize(sessionMode);
        var sid = MinimalSessionProvider.GenerateSessionId();
        var deviceLabel = DescribeDevice(Request.Headers.UserAgent.ToString());
        var created = await sessions.CreateSessionAsync(
            new CreateSessionCommand(actor, sid, revision, amr, effectiveMode, deviceLabel),
            HttpContext.RequestAborted);
        if (created.IsError)
        {
            return Failure(created.FirstError);
        }

        PortalProtectedTokens.ClearPendingMfaSignIn(HttpContext);
        await WriteAccountCookieAsync(actor, sid, revision, amr, created.Value.AuthTimeUtc, created.Value);

        if (SafeReturnUrl is { } resumeUrl)
        {
            return LocalRedirect(resumeUrl);
        }

        return RedirectToPage("/Account/SignIn", new { complete = true });
    }

    protected async Task<ClaimsPrincipal> WriteAccountCookieAsync(
        Guid actor,
        string sid,
        long revision,
        IReadOnlyList<string> amr,
        DateTimeOffset authTimeUtc,
        ProviderSessionRecord session)
    {
        ArgumentNullException.ThrowIfNull(amr);
        ArgumentNullException.ThrowIfNull(session);
        var culture = CultureInfo.InvariantCulture;
        var claims = new List<Claim>(5 + amr.Count)
        {
            new(ClaimTypes.NameIdentifier, actor.ToString("D")),
            new("sid", sid),
            new("security_revision", revision.ToString(culture)),
            new("auth_time", authTimeUtc.ToUnixTimeSeconds().ToString(culture)),
            new("session_mode", session.Mode),
        };
        foreach (var method in amr)
        {
            claims.Add(new Claim("amr", method));
        }

        var isPersistent = string.Equals(session.Mode, SessionModes.Remembered, StringComparison.Ordinal);
        var props = new AuthenticationProperties
        {
            IsPersistent = isPersistent,
            ExpiresUtc = isPersistent ? session.IdleExpiresAtUtc : session.AbsoluteExpiresAtUtc,
        };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, IdentityConstants.ApplicationScheme));
        await HttpContext.SignInAsync(IdentityConstants.ApplicationScheme, principal, props);
        return principal;
    }

    protected IActionResult? RequireFreshProofOrRedirect(
        SensitiveOperation operation,
        string returnPath,
        string focusElementId)
    {
        ArgumentNullException.ThrowIfNull(returnPath);
        ArgumentNullException.ThrowIfNull(focusElementId);
        var clock = HttpContext.RequestServices.GetRequiredService<TimeProvider>();
        var evaluation = FreshProofPolicy.Evaluate(
            operation,
            ValidatedSession,
            clock.GetUtcNow(),
            PortalSettings.RecentAuthenticationSeconds);
        if (!evaluation.IsError)
        {
            return null;
        }

        RecordStepUp(operation.ToString(), "required");
        var req = FreshProofPolicy.ForOperation(operation, PortalSettings.RecentAuthenticationSeconds);
        var token = PortalProtectedTokens.ProtectStepUpTarget(
            HttpContext,
            returnPath,
            focusElementId,
            clock.GetUtcNow(),
            req.RequiresSecondFactorWhenEnrolled);
        return RedirectToPage("/Account/VerifyAdditional", new { mode = "stepup", target = token, returnUrl = SafeReturnUrl });
    }

    protected void RecordScreen(string screen, string outcome = "view") =>
        IdentityTelemetry.PortalScreenCounter.Add(
            1,
            new KeyValuePair<string, object?>("screen", screen),
            new KeyValuePair<string, object?>("locale", CurrentLocale),
            new KeyValuePair<string, object?>("outcome", outcome));

    protected void RecordStepUp(string operation, string outcome) =>
        IdentityTelemetry.PortalStepUpCounter.Add(
            1,
            new KeyValuePair<string, object?>("operation", operation),
            new KeyValuePair<string, object?>("locale", CurrentLocale),
            new KeyValuePair<string, object?>("outcome", outcome));

    protected internal static string DescribeDevice(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return "Web browser";
        }

        var browser = userAgent.Contains("Firefox", StringComparison.OrdinalIgnoreCase) ? "Firefox"
            : userAgent.Contains("Edg/", StringComparison.OrdinalIgnoreCase) ? "Edge"
            : userAgent.Contains("Chrome", StringComparison.OrdinalIgnoreCase) ? "Chrome"
            : userAgent.Contains("Safari", StringComparison.OrdinalIgnoreCase) ? "Safari"
            : "Browser";
        var os = userAgent.Contains("Android", StringComparison.OrdinalIgnoreCase) ? "Android"
            : userAgent.Contains("iPhone", StringComparison.OrdinalIgnoreCase)
                || userAgent.Contains("iPad", StringComparison.OrdinalIgnoreCase) ? "iOS"
            : userAgent.Contains("Mac OS", StringComparison.OrdinalIgnoreCase) ? "macOS"
            : userAgent.Contains("Windows", StringComparison.OrdinalIgnoreCase) ? "Windows"
            : userAgent.Contains("Linux", StringComparison.OrdinalIgnoreCase) ? "Linux"
            : "Device";
        return $"{browser} on {os}";
    }
}
