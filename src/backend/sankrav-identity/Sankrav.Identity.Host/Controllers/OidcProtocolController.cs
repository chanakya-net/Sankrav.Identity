using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Oidc;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Oidc;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sankrav.Identity.Host.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
public sealed class OidcProtocolController(
    ISubjectProvider subjectProvider,
    ISessionProvider sessionProvider,
    ISessionService sessionService,
    OidcClaimsBuilder claimsBuilder,
    OidcRequestStoreContext storeContext,
    IApplicationTests applicationTests,
    TimeProvider clock) : ControllerBase
{
    [HttpGet("/connect/authorize")]
    [HttpPost("/connect/authorize")]
    public async Task<IActionResult> Authorize(CancellationToken cancellationToken)
    {
        var mandatoryMfa = HttpContext.Items[OidcHttpContextKeys.MandatoryMfa] is true;
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("OpenID Connect authorization request cannot be retrieved.");
        var client = HttpContext.Items[OidcHttpContextKeys.ValidatedClient] as ClientRegistration
            ?? throw new InvalidOperationException("Validated client registration missing from context.");

        var cookieState = HttpContext.Items.TryGetValue(AccountCookie.ValidatedStateKey, out var rawCookie)
            ? rawCookie as AuthenticatedCookieState
            : null;
        var now = clock.GetUtcNow();
        var reauthenticatedAfter = OidcReauthChallenge.ConsumeIfFreshReauth(
            HttpContext,
            client.ClientId,
            request.State ?? string.Empty,
            cookieState,
            now);
        var continueConfirmed = OidcReauthChallenge.ConsumeContinueConfirmation(
            HttpContext,
            client.ClientId,
            request.State ?? string.Empty,
            cookieState,
            now);
        var sharedDevice = client.SharedDeviceDefault
            || string.Equals(request.GetParameter("shared_device")?.ToString(), "true", StringComparison.OrdinalIgnoreCase);
        var interaction = BuildInteractionRequest(request, reauthenticatedAfter, sharedDevice, continueConfirmed);
        interaction = interaction with { MandatoryMfa = mandatoryMfa || GuidedMfa(request) };
        var testAccount = ApplicationTestPolicy.IsTestEmail(cookieState?.VerifiedEmail);
        if (testAccount || HttpContext.Items[OidcHttpContextKeys.Testing] is true)
        {
            if (!testAccount || !await applicationTests.AdmitsAsync(client.ClientId, cookieState!.AccountId, cancellationToken))
            {
                return ForbidOidc(Errors.TemporarilyUnavailable, ProtocolErrorMapper.Unavailable);
            }

            // The operator already chose this account on the test page, and it has no password to enter again.
            interaction = interaction with { ContinueConfirmed = true, ReauthenticatedAfterUtc = cookieState.AuthTimeUtc };
        }

        var decision = AuthorizationInteractionPolicy.Evaluate(interaction, cookieState, now);

        if (HandleInteractionDecision(decision, request, client, cookieState, interaction, now) is { } earlyResult)
        {
            return earlyResult;
        }

        var activeCookie = cookieState!;
        var session = sessionProvider.IssueOrResume(
            activeCookie.AccountId,
            activeCookie.AuthTimeUtc,
            activeCookie.Amr,
            activeCookie.SessionId);
        storeContext.IssuingSessionId = session.SessionId;
        var principal = CreateAuthorizationCodePrincipal(activeCookie, session, client, request);

        IdentityTelemetry.OidcAuthorizeCounter.Add(
            1,
            new KeyValuePair<string, object?>("client_id", client.ClientId),
            new KeyValuePair<string, object?>("outcome", "code_issued"));
        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private IActionResult? HandleInteractionDecision(
        InteractionOutcome decision,
        OpenIddictRequest request,
        ClientRegistration client,
        AuthenticatedCookieState? cookieState,
        InteractionRequest interaction,
        DateTimeOffset now)
    {
        if (decision == InteractionOutcome.RejectInteractionRequired)
        {
            return ForbidOidc(Errors.InteractionRequired, ProtocolErrorMapper.InteractionRequired);
        }

        if (decision == InteractionOutcome.RejectUnmetRequirements)
        {
            return ForbidOidc("unmet_authentication_requirements", ProtocolErrorMapper.InteractionRequired);
        }

        if (decision == InteractionOutcome.RejectContactRequired)
        {
            return ForbidOidc("contact_required", ProtocolErrorMapper.ContactRequired);
        }

        if (decision == InteractionOutcome.AllowIssue)
        {
            return null;
        }

        if (decision is InteractionOutcome.RequireFreshSignIn or InteractionOutcome.RequireStepUp)
        {
            OidcReauthChallenge.Issue(
                HttpContext,
                client.ClientId,
                request.State ?? string.Empty,
                cookieState?.SessionId,
                now);
        }
        else if (decision == InteractionOutcome.RequireMfaEnrollment)
        {
            // Enrollment proves the new authenticator on the same session, so preserve an earlier
            // request-bound fresh primary proof or require enrollment to advance auth_time.
            OidcReauthChallenge.Issue(
                HttpContext,
                client.ClientId,
                request.State ?? string.Empty,
                cookieState?.SessionId,
                interaction.ReauthenticatedAfterUtc ?? now);
        }
        else if (decision == InteractionOutcome.RequireVerifiedEmail
            && interaction.ReauthenticatedAfterUtc is { } priorReauth)
        {
            // Carry forward proof of fresh sign-in ONLY when this same authorize request already signed in fresh.
            OidcReauthChallenge.Issue(
                HttpContext,
                client.ClientId,
                request.State ?? string.Empty,
                cookieState?.SessionId,
                priorReauth);
        }

        var redirectUrl = BuildInteractionRedirectUrl(request, interaction, decision);
        IdentityTelemetry.OidcAuthorizeCounter.Add(
            1,
            new KeyValuePair<string, object?>("client_id", client.ClientId),
            new KeyValuePair<string, object?>("outcome", "interaction_redirect"));
        return Redirect(redirectUrl);
    }

    [HttpPost("/connect/token")]
    [Produces("application/json")]
    public async Task<IActionResult> Exchange(CancellationToken cancellationToken)
    {
        var auth = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var codePrincipal = auth.Principal;
        var client = HttpContext.Items[OidcHttpContextKeys.ValidatedClient] as ClientRegistration;
        if (codePrincipal is null || client is null)
        {
            return ForbidOidc(Errors.InvalidGrant, ProtocolErrorMapper.InvalidProof);
        }

        return await CompleteExchangeAsync(codePrincipal, client, cancellationToken);
    }

    private async Task<IActionResult> CompleteExchangeAsync(
        ClaimsPrincipal codePrincipal,
        ClientRegistration client,
        CancellationToken cancellationToken)
    {
        var snapshot = storeContext.AccountSnapshot;
        var codeRevision = ParseLongClaim(codePrincipal, "security_revision");
        if (snapshot is null
            || !string.Equals(snapshot.Status, "active", StringComparison.Ordinal)
            || ParseLongClaim(codePrincipal, "client_revision") != storeContext.ClientRevision
            || snapshot.SecurityRevision != codeRevision
            || snapshot.PriorBindingRevoked)
        {
            await storeContext.InvalidateLoadedCodeAsync("stale_or_inactive", cancellationToken);
            var code = snapshot is not null && snapshot.SecurityRevision != codeRevision
                ? ProtocolErrorMapper.StaleEvidence
                : ProtocolErrorMapper.InvalidProof;
            return ForbidOidc(Errors.InvalidGrant, code);
        }

        var session = ReadSessionFromCode(codePrincipal, snapshot.AccountId);
        if (session is null)
        {
            await storeContext.InvalidateLoadedCodeAsync("missing_amr", cancellationToken);
            return ForbidOidc(Errors.InvalidGrant, ProtocolErrorMapper.InvalidProof);
        }

        var requestedScopes = new HashSet<string>(codePrincipal.GetScopes(), StringComparer.Ordinal);
        var claimsResult = claimsBuilder.Build(
            OidcRequestStoreContext.ToClaimsSnapshot(snapshot),
            session,
            client,
            requestedScopes);
        if (claimsResult.IsError)
        {
            return ForbidOidc(Errors.InvalidGrant, ProtocolErrorMapper.InvalidProof);
        }

        storeContext.PendingBinding = new PendingSessionBinding(
            session.SessionId,
            client.ClientId,
            client.Product,
            snapshot.AccountId,
            session.AuthTimeUtc,
            string.Join(' ', session.Amr),
            snapshot.SecurityRevision,
            !string.IsNullOrWhiteSpace(client.BackchannelLogoutUri));

        var identityPrincipal = CreateIdentityTokenPrincipal(codePrincipal, claimsResult.Value, client);
        return SignIn(identityPrincipal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    [HttpGet("/connect/logout")]
    [HttpPost("/connect/logout")]
    public async Task<IActionResult> Logout(CancellationToken cancellationToken)
    {
        var request = HttpContext.GetOpenIddictServerRequest();
        var originProduct = HttpContext.Items.TryGetValue(OidcHttpContextKeys.LogoutOriginProduct, out var rawOrigin)
            ? rawOrigin as string
            : null;
        if (HttpContext.Items.TryGetValue(AccountCookie.ValidatedStateKey, out var rawCookie)
            && rawCookie is AuthenticatedCookieState active)
        {
            var signOut = await sessionService.SignOutSessionAsync(
                active.AccountId,
                active.SessionId,
                "sign_out_here",
                cancellationToken,
                originProduct);
            if (signOut.IsError && signOut.FirstError != Domain.Common.Errors.Errors.Portal.SessionNotFound)
            {
                Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                var html = ApplyAuthorizeErrorPageHandler.BuildErrorHtml(
                    ProtocolErrorMapper.Unavailable,
                    HttpContext.TraceIdentifier);
                return Content(html, "text/html; charset=utf-8");
            }
        }

        PortalProtectedTokens.ClearSignInState(HttpContext);
        await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        if (request is not null && !string.IsNullOrWhiteSpace(request.PostLogoutRedirectUri))
        {
            return SignOut(
                new AuthenticationProperties { RedirectUri = request.PostLogoutRedirectUri },
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        return Redirect("/Account/SignIn");
    }

    private ClaimsPrincipal CreateAuthorizationCodePrincipal(
        AuthenticatedCookieState cookie,
        ProviderSession session,
        ClientRegistration client,
        OpenIddictRequest request)
    {
        var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        identity.SetClaim(Claims.Subject, subjectProvider.GetSubject(cookie.AccountId));
        identity.SetClaim("sid", session.SessionId);
        identity.SetClaim("auth_time", session.AuthTimeUtc.ToUnixTimeSeconds());
        identity.SetClaim("security_revision", cookie.SecurityRevision);
        identity.SetClaim("client_revision", (long)HttpContext.Items[OidcHttpContextKeys.ClientRevision]!);
        foreach (var method in session.Amr)
        {
            identity.AddClaim(new Claim("amr", method));
        }

        var principal = new ClaimsPrincipal(identity);
        var grantedScopes = request.GetScopes().Where(client.AllowsScope).Distinct(StringComparer.Ordinal).ToArray();
        principal.SetScopes(grantedScopes);
        principal.SetAudiences(client.ClientId);
        principal.SetDestinations(_ => [Destinations.IdentityToken]);
        return principal;
    }

    private static ClaimsPrincipal CreateIdentityTokenPrincipal(
        ClaimsPrincipal codePrincipal,
        BuiltIdentityClaims claims,
        ClientRegistration client)
    {
        var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        identity.AddClaim(new Claim(Claims.Subject, claims.Subject));
        identity.AddClaim(new Claim("sid", claims.SessionId));
        identity.AddClaim(new Claim(
            "auth_time",
            claims.AuthTimeUnixSeconds.ToString(CultureInfo.InvariantCulture),
            ClaimValueTypes.Integer64));
        identity.AddClaim(new Claim(
            "security_revision",
            claims.SecurityRevision.ToString(CultureInfo.InvariantCulture),
            ClaimValueTypes.Integer64));
        foreach (var method in claims.Amr)
        {
            identity.AddClaim(new Claim("amr", method));
        }

        if (!string.IsNullOrWhiteSpace(claims.Name))
        {
            identity.AddClaim(new Claim(Claims.Name, claims.Name));
        }

        if (!string.IsNullOrWhiteSpace(claims.Email) && claims.EmailVerified == true)
        {
            identity.AddClaim(new Claim(Claims.Email, claims.Email));
            identity.AddClaim(new Claim(Claims.EmailVerified, "true", ClaimValueTypes.Boolean));
        }

        if (!string.IsNullOrWhiteSpace(claims.PhoneNumber) && claims.PhoneNumberVerified == true)
        {
            identity.AddClaim(new Claim(Claims.PhoneNumber, claims.PhoneNumber));
            identity.AddClaim(new Claim(Claims.PhoneNumberVerified, "true", ClaimValueTypes.Boolean));
        }

        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes(claims.GrantedScopes);
        principal.SetAudiences(client.ClientId);
        if (codePrincipal.GetAuthorizationId() is { } authId)
        {
            principal.SetAuthorizationId(authId);
        }

        principal.SetDestinations(_ => [Destinations.IdentityToken]);
        return principal;
    }

    private ProviderSession? ReadSessionFromCode(ClaimsPrincipal codePrincipal, Guid accountId)
    {
        var sid = codePrincipal.GetClaim("sid");
        var authTimeSeconds = ParseLongClaim(codePrincipal, "auth_time");
        var amr = codePrincipal.FindAll("amr")
            .Select(c => c.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (string.IsNullOrWhiteSpace(sid) || authTimeSeconds <= 0 || amr.Length == 0)
        {
            return null;
        }

        var authTime = DateTimeOffset.FromUnixTimeSeconds(authTimeSeconds);
        return sessionProvider.IssueOrResume(accountId, authTime, amr, sid);
    }

    private static InteractionRequest BuildInteractionRequest(
        OpenIddictRequest request,
        DateTimeOffset? reauthenticatedAfterUtc,
        bool sharedDeviceMode,
        bool continueConfirmed)
    {
        var acr = request.AcrValues;
        var requiredMethods = string.IsNullOrWhiteSpace(acr)
            ? Array.Empty<string>()
            : acr.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var requireVerifiedEmail = string.Equals(
            request.GetParameter("required_verified_email")?.ToString(),
            "true",
            StringComparison.OrdinalIgnoreCase);

        return new InteractionRequest(
            request.Prompt,
            request.MaxAge,
            requiredMethods,
            requireVerifiedEmail,
            request.LoginHint,
            request.UiLocales,
            reauthenticatedAfterUtc,
            sharedDeviceMode,
            continueConfirmed);
    }

    private static bool GuidedMfa(OpenIddictRequest request) =>
        request.GetParameter("require_mfa")?.ToString() == "true"
        && request.AcrValues?.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains("mfa", StringComparer.Ordinal) == true;

    private static string BuildInteractionRedirectUrl(
        OpenIddictRequest request,
        InteractionRequest interaction,
        InteractionOutcome decision)
    {
        // Rebuild returnUrl from allowlisted protocol parameters only; never reflect untrusted parameters.
        var allowed = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["response_type"] = request.ResponseType,
            ["client_id"] = request.ClientId,
            ["redirect_uri"] = request.RedirectUri,
            ["scope"] = request.Scope,
            ["state"] = request.State,
            ["nonce"] = request.Nonce,
            ["code_challenge"] = request.CodeChallenge,
            ["code_challenge_method"] = request.CodeChallengeMethod,
        };
        if (request.MaxAge.HasValue)
        {
            allowed["max_age"] = request.MaxAge.Value.ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(request.AcrValues))
        {
            allowed["acr_values"] = request.AcrValues;
        }

        if (!string.IsNullOrWhiteSpace(request.UiLocales))
        {
            allowed["ui_locales"] = request.UiLocales;
        }

        if (GuidedMfa(request))
        {
            allowed["require_mfa"] = "true";
        }

        if (interaction.RequireVerifiedEmail)
        {
            allowed["required_verified_email"] = "true";
        }

        if (interaction.SharedDeviceMode)
        {
            allowed["shared_device"] = "true";
        }

        var returnUrl = QueryHelpers.AddQueryString("/connect/authorize", allowed);
        var query = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["returnUrl"] = returnUrl,
        };
        if (!string.IsNullOrWhiteSpace(interaction.LoginHint))
        {
            query["login_hint"] = interaction.LoginHint;
        }

        if (!string.IsNullOrWhiteSpace(interaction.UiLocales))
        {
            query["ui_locales"] = interaction.UiLocales;
        }

        if (interaction.SharedDeviceMode)
        {
            query["shared"] = "true";
        }

        if (decision == InteractionOutcome.RequireStepUp)
        {
            query["mode"] = "stepup";
        }

        return QueryHelpers.AddQueryString(InteractionPage(decision), query);
    }

    private static string InteractionPage(InteractionOutcome decision) => decision switch
    {
        InteractionOutcome.RequireContinueAs => "/Account/ContinueAs",
        InteractionOutcome.RequireVerifiedEmail => "/Account/AddEmail",
        InteractionOutcome.RequireStepUp => "/Account/VerifyAdditional",
        InteractionOutcome.RequireMfaEnrollment => "/Account/Security",
        _ => "/Account/SignIn",
    };

    private ForbidResult ForbidOidc(string oauthError, string problemCode)
    {
        HttpContext.Items[OidcHttpContextKeys.ProtocolErrorCode] = problemCode;
        var props = new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = oauthError,
        });
        return Forbid(props, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static long ParseLongClaim(ClaimsPrincipal principal, string claimType) =>
        long.TryParse(principal.GetClaim(claimType), CultureInfo.InvariantCulture, out var value) ? value : 0;
}
