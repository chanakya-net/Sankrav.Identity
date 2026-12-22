using System.Net;
using System.Text;
using Microsoft.AspNetCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Oidc;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sankrav.Identity.Host.Oidc;

internal static class OidcHttpContextKeys
{
    public const string ValidatedClient = "Sankrav.Identity.Oidc.ValidatedClient";
    public const string RedirectVerified = "Sankrav.Identity.Oidc.RedirectVerified";
    public const string ProtocolErrorCode = "Sankrav.Identity.Oidc.ProtocolErrorCode";
    public const string RedemptionStartedTicks = "Sankrav.Identity.Oidc.RedemptionStartedTicks";
    public const string ClientRevision = "Sankrav.Identity.Oidc.ClientRevision";
    public const string MandatoryMfa = "Sankrav.Identity.Oidc.MandatoryMfa";
    public const string Testing = "Sankrav.Identity.Oidc.Testing";
    public const string LogoutOriginProduct = "Sankrav.Identity.Oidc.LogoutOriginProduct";
}

internal sealed class ValidateAuthorizeRequestHandler(OidcRequestClientRegistry registry)
    : IOpenIddictServerHandler<ValidateAuthorizationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateAuthorizationRequestContext>()
            .UseScopedHandler<ValidateAuthorizeRequestHandler>()
            .SetOrder(int.MinValue + 1000)
            .Build();

    public async ValueTask HandleAsync(ValidateAuthorizationRequestContext context)
    {
        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        var clientId = context.ClientId;
        if (string.IsNullOrWhiteSpace(clientId))
        {
            RejectOnOrigin(context, http, Errors.InvalidRequest, ProtocolErrorMapper.InvalidProof, "Client identifier is required.");
            return;
        }

        var admission = await registry.FindForAdmissionAsync(clientId, context.CancellationToken);
        var client = admission?.Registration;
        if (client is null)
        {
            RejectOnOrigin(context, http, Errors.InvalidClient, ProtocolErrorMapper.InvalidClient, "Unknown client.");
            return;
        }

        if (client.Disabled || admission!.EmergencyStop)
        {
            IdentityTelemetry.OidcDisabledClientCounter.Add(
                1,
                new KeyValuePair<string, object?>("client_id", client.ClientId),
                new KeyValuePair<string, object?>("endpoint", "authorize"));
            RejectOnOrigin(context, http, Errors.ServerError, ProtocolErrorMapper.Unavailable, "Client unavailable.");
            return;
        }

        if (string.IsNullOrWhiteSpace(context.RedirectUri) || !client.HasRedirectUri(context.RedirectUri))
        {
            RejectOnOrigin(context, http, Errors.InvalidRequest, ProtocolErrorMapper.InvalidProof, "Redirect URI mismatch.");
            return;
        }

        registry.Accepted = client;
        if (http is not null)
        {
            http.Items[OidcHttpContextKeys.ValidatedClient] = client;
            http.Items[OidcHttpContextKeys.RedirectVerified] = true;
            http.Items[OidcHttpContextKeys.ClientRevision] = admission!.Revision;
            http.Items[OidcHttpContextKeys.MandatoryMfa] = admission!.MandatoryMfa;
            http.Items[OidcHttpContextKeys.Testing] = admission!.Testing;
        }

        ValidateProtocolParameters(context, http, client);
    }

    private static void ValidateProtocolParameters(
        ValidateAuthorizationRequestContext context,
        HttpContext? http,
        ClientRegistration client)
    {
        var req = context.Request;
        if (!string.Equals(req.ResponseType, ResponseTypes.Code, StringComparison.Ordinal))
        {
            RejectOnOrigin(context, http, Errors.UnsupportedResponseType, ProtocolErrorMapper.InvalidProof, "Only code flow is supported.");
            return;
        }

        if (string.IsNullOrWhiteSpace(req.State) || string.IsNullOrWhiteSpace(req.Nonce))
        {
            RejectOnOrigin(context, http, Errors.InvalidRequest, ProtocolErrorMapper.InvalidProof, "State and nonce are required.");
            return;
        }

        if (string.IsNullOrWhiteSpace(req.CodeChallenge)
            || !string.Equals(req.CodeChallengeMethod, CodeChallengeMethods.Sha256, StringComparison.Ordinal))
        {
            RejectOnOrigin(context, http, Errors.InvalidRequest, ProtocolErrorMapper.InvalidProof, "PKCE S256 is required.");
            return;
        }

        var scopes = req.GetScopes();
        if (!scopes.Contains(Scopes.OpenId) || scopes.Any(s => !client.AllowsScope(s)))
        {
            RejectOnOrigin(context, http, Errors.InvalidScope, ProtocolErrorMapper.InvalidProof, "Requested scope is not permitted.");
        }
    }

    private static void RejectOnOrigin(
        ValidateAuthorizationRequestContext context,
        HttpContext? http,
        string oauthError,
        string problemCode,
        string description)
    {
        if (http is not null)
        {
            http.Items[OidcHttpContextKeys.RedirectVerified] = false;
            http.Items[OidcHttpContextKeys.ProtocolErrorCode] = problemCode;
        }

        var metricClientId = http is not null
            && http.Items.TryGetValue(OidcHttpContextKeys.ValidatedClient, out var reg)
            && reg is ClientRegistration validClient
            ? validClient.ClientId
            : "unknown";
        IdentityTelemetry.OidcAuthorizeCounter.Add(
            1,
            new KeyValuePair<string, object?>("client_id", metricClientId),
            new KeyValuePair<string, object?>("outcome", problemCode));
        context.Reject(error: oauthError, description: description);
    }
}

internal sealed class ApplyAuthorizeErrorPageHandler
    : IOpenIddictServerHandler<ApplyAuthorizationResponseContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyAuthorizationResponseContext>()
            .UseSingletonHandler<ApplyAuthorizeErrorPageHandler>()
            .SetOrder(int.MinValue + 1000)
            .Build();

    public async ValueTask HandleAsync(ApplyAuthorizationResponseContext context)
    {
        if (string.IsNullOrEmpty(context.Error))
        {
            return;
        }

        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        if (http is null)
        {
            return;
        }

        var redirectVerified = http.Items.TryGetValue(OidcHttpContextKeys.RedirectVerified, out var verified)
            && verified is true;
        if (redirectVerified && !string.IsNullOrWhiteSpace(context.RedirectUri ?? context.Request?.RedirectUri))
        {
            return;
        }

        var rawCode = http.Items.TryGetValue(OidcHttpContextKeys.ProtocolErrorCode, out var mapped)
            ? mapped as string
            : context.Error;
        var problem = ProtocolErrorMapper.MapOAuthError(rawCode, http.TraceIdentifier);
        http.Response.StatusCode = problem.HttpStatusCode;
        http.Response.ContentType = "text/html; charset=utf-8";
        var html = BuildErrorHtml(problem.Problem.Code, problem.Problem.TraceId);
        await http.Response.WriteAsync(html, Encoding.UTF8, context.CancellationToken);
        context.HandleRequest();
    }

    internal static string BuildErrorHtml(string code, string traceId)
    {
        var safeCode = WebUtility.HtmlEncode(code);
        var safeTrace = WebUtility.HtmlEncode(traceId);
        return $"""
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <meta name="viewport" content="width=device-width, initial-scale=1" />
              <title>Sign-in request cannot continue</title>
            </head>
            <body>
              <main>
                <h1>Sign-in request cannot continue</h1>
                <p>The application request could not be completed safely. Return to the application and start again.</p>
                <p data-error-code="{safeCode}">Reference: {safeCode} ({safeTrace})</p>
              </main>
            </body>
            </html>
            """;
    }
}

internal sealed class ValidateEndSessionHandler(IClientRegistryReader registry)
    : IOpenIddictServerHandler<ValidateEndSessionRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateEndSessionRequestContext>()
            .UseScopedHandler<ValidateEndSessionHandler>()
            .SetOrder(int.MinValue + 1000)
            .Build();

    public async ValueTask HandleAsync(ValidateEndSessionRequestContext context)
    {
        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        var postLogoutUri = context.PostLogoutRedirectUri;
        var clientId = context.Request.GetParameter("client_id")?.ToString()?.Trim();
        if (!string.IsNullOrWhiteSpace(postLogoutUri))
        {
            var allowed = await registry.IsPostLogoutRedirectAllowedAsync(
                postLogoutUri,
                clientId,
                context.CancellationToken);
            if (!allowed)
            {
                if (http is not null)
                {
                    http.Items[OidcHttpContextKeys.RedirectVerified] = false;
                    http.Items[OidcHttpContextKeys.ProtocolErrorCode] = ProtocolErrorMapper.InvalidProof;
                }

                context.Reject(
                    error: Errors.InvalidRequest,
                    description: "The post_logout_redirect_uri is not registered.");
            }
        }
    }
}

internal sealed class ResolveEndSessionOriginHandler(IClientRegistryReader registry)
    : IOpenIddictServerHandler<ValidateEndSessionRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateEndSessionRequestContext>()
            .UseScopedHandler<ResolveEndSessionOriginHandler>()
            .SetOrder(int.MaxValue - 1000)
            .Build();

    public async ValueTask HandleAsync(ValidateEndSessionRequestContext context)
    {
        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        if (http is null)
        {
            return;
        }

        var postLogoutUri = context.PostLogoutRedirectUri;
        var verifiedClientId = ResolveVerifiedHintClientId(context);
        if (!string.IsNullOrWhiteSpace(verifiedClientId) && !string.IsNullOrWhiteSpace(postLogoutUri))
        {
            var allowedForHint = await registry.IsPostLogoutRedirectAllowedAsync(
                postLogoutUri,
                verifiedClientId,
                context.CancellationToken);
            if (!allowedForHint)
            {
                http.Items[OidcHttpContextKeys.RedirectVerified] = false;
                http.Items[OidcHttpContextKeys.ProtocolErrorCode] = ProtocolErrorMapper.InvalidProof;
                context.Reject(
                    error: Errors.InvalidRequest,
                    description: "The post_logout_redirect_uri does not belong to the id_token_hint client.");
                return;
            }
        }

        var origin = await ResolveTrustedOriginProductAsync(verifiedClientId, postLogoutUri, context.CancellationToken);
        if (!string.IsNullOrWhiteSpace(origin))
        {
            http.Items[OidcHttpContextKeys.LogoutOriginProduct] = origin;
        }
    }

    private static string? ResolveVerifiedHintClientId(ValidateEndSessionRequestContext context)
    {
        var principal = context.IdentityTokenHintPrincipal;
        if (principal is null)
        {
            return null;
        }

        var audiences = principal.GetAudiences();
        return audiences.Length == 1 ? audiences[0] : principal.GetClaim(Claims.AuthorizedParty);
    }

    private async Task<string?> ResolveTrustedOriginProductAsync(
        string? verifiedHintClientId,
        string? postLogoutUri,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(verifiedHintClientId))
        {
            var byId = await registry.FindByClientIdAsync(verifiedHintClientId, cancellationToken);
            return byId?.Product;
        }

        if (!string.IsNullOrWhiteSpace(postLogoutUri))
        {
            var active = await registry.GetActiveClientsAsync(cancellationToken);
            var matchedProducts = active
                .Where(c => c.HasLogoutUri(postLogoutUri))
                .Select(c => c.Product)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            if (matchedProducts.Length == 1)
            {
                return matchedProducts[0];
            }
        }

        return null;
    }
}

internal sealed class ApplyEndSessionErrorPageHandler
    : IOpenIddictServerHandler<ApplyEndSessionResponseContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyEndSessionResponseContext>()
            .UseSingletonHandler<ApplyEndSessionErrorPageHandler>()
            .SetOrder(int.MinValue + 1000)
            .Build();

    public async ValueTask HandleAsync(ApplyEndSessionResponseContext context)
    {
        if (string.IsNullOrEmpty(context.Error))
        {
            return;
        }

        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        if (http is null)
        {
            return;
        }

        var problem = ProtocolErrorMapper.MapOAuthError(context.Error, http.TraceIdentifier);
        http.Response.StatusCode = problem.HttpStatusCode;
        http.Response.ContentType = "text/html; charset=utf-8";
        var html = ApplyAuthorizeErrorPageHandler.BuildErrorHtml(problem.Problem.Code, problem.Problem.TraceId);
        await http.Response.WriteAsync(html, Encoding.UTF8, context.CancellationToken);
        context.HandleRequest();
    }
}
