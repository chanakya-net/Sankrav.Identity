using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Host.Authentication;

public sealed class ProductServiceAuthenticationOptions : AuthenticationSchemeOptions
{
    public string[] InvitationClients { get; set; } = [];
}

public sealed class ProductServiceAuthenticationHandler(
    IOptionsMonitor<ProductServiceAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IClientRegistryReader registry,
    InternalServiceCredentialCache credentialCache)
    : AuthenticationHandler<ProductServiceAuthenticationOptions>(options, logger, encoder)
{
    public const string SchemeName = "ProductService";
    public const string StatusPolicy = "ProductStatusPolicy";
    public const string InvitationPolicy = "ProductInvitationPolicy";
    public const string InvitationClientClaim = "sankrav_invitation_client";
    public const string InvitationPurposeValue = "product-invitation";
    public const string SignalPolicy = "ProductSignalPolicy";
    public const string ProductClaimType = "sankrav_product";
    public const string PurposeClaimType = "sankrav_service_purpose";
    public const string StatusPurposeValue = "status-query";
    public const string SignalPurposeValue = "product-signal";
    public const string ServiceKeyHeaderName = "X-Sankrav-Service-Key";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (Request.Path.StartsWithSegments("/api/v1/invitations", StringComparison.OrdinalIgnoreCase))
        {
            return await AuthenticateInvitationAsync();
        }
        var purpose = ResolveRequiredPurpose(Request.Path);
        if (purpose is null)
        {
            return AuthenticateResult.NoResult();
        }

        var token = ExtractCredential(Request);
        if (string.IsNullOrWhiteSpace(token))
        {
            return AuthenticateResult.Fail("Missing product service credential.");
        }

        var products = await registry.GetServiceProductsAsync(Context.RequestAborted);
        if (products.Count == 0)
        {
            return AuthenticateResult.Fail("No active products registered.");
        }

        var providedBytes = Encoding.UTF8.GetBytes(token);
        string? matchedProduct = null;
        var matches = 0;
        foreach (var product in products)
        {
            var secretResult = await credentialCache.GetCredentialAsync(
                purpose.Value,
                product,
                Context.RequestAborted);
            if (secretResult.IsError)
            {
                continue;
            }

            var expectedBytes = Encoding.UTF8.GetBytes(secretResult.Value);
            if (CryptographicOperations.FixedTimeEquals(providedBytes, expectedBytes))
            {
                matchedProduct = product;
                matches++;
            }
        }

        if (matchedProduct is null || matches != 1)
        {
            return AuthenticateResult.Fail("Invalid product service credential.");
        }

        var purposeValue = purpose.Value == ServiceCredentialPurpose.ProductSignal
            ? SignalPurposeValue
            : StatusPurposeValue;
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, $"product:{matchedProduct}"),
            new Claim(ProductClaimType, matchedProduct),
            new Claim(PurposeClaimType, purposeValue),
        };
        var identity = new ClaimsIdentity(claims, SchemeName);
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName);
        return AuthenticateResult.Success(ticket);
    }

    private async Task<AuthenticateResult> AuthenticateInvitationAsync()
    {
        const string denied = "Invalid invitation credential.";
        if (Request.Headers["X-Sankrav-Client"] is not [string { Length: > 0 and <= 90 } clientId]
            || Request.Headers.Authorization is not [string { Length: >= 39 and <= 2048 } header]
            || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            || Request.Headers.ContainsKey(ServiceKeyHeaderName))
        {
            return AuthenticateResult.Fail(denied);
        }

        if (!Options.InvitationClients.Contains(clientId, StringComparer.Ordinal))
        {
            return AuthenticateResult.Fail(denied);
        }

        var ct = Context.RequestAborted;
        var active = await registry.GetActiveClientsAsync(ct);
        var enabled = active.Where(client => client is { IsConfidential: true, Disabled: false, Platform: "web" }
            && Options.InvitationClients.Contains(client.ClientId, StringComparer.Ordinal))
            .Select(client => client.ClientId)
            .ToArray();
        if (!enabled.Contains(clientId, StringComparer.Ordinal))
        {
            return AuthenticateResult.Fail(denied);
        }

        // A bad credential can cause at most a lookup for the selected, registered invitation client.
        // Only compare other enabled credentials after proving possession of the selected key.
        var token = Encoding.UTF8.GetBytes(header[7..]);
        if (!await MatchesInvitationAsync(clientId, token, ct))
        {
            return AuthenticateResult.Fail(denied);
        }
        foreach (var candidate in enabled)
        {
            if (candidate != clientId && await MatchesInvitationAsync(candidate, token, ct))
            {
                return AuthenticateResult.Fail(denied);
            }
        }
        var admission = await registry.FindForAdmissionAsync(clientId, ct);
        if (admission is not { EmergencyStop: false, Registration: { Disabled: false, IsConfidential: true, Platform: "web" } client }
            || client.ClientId != clientId)
        {
            return AuthenticateResult.Fail(denied);
        }
        var identity = new ClaimsIdentity(SchemeName);
        identity.AddClaim(new Claim(ProductClaimType, client.Product));
        identity.AddClaim(new Claim(InvitationClientClaim, client.ClientId));
        identity.AddClaim(new Claim(PurposeClaimType, InvitationPurposeValue));
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    private async Task<bool> MatchesInvitationAsync(string client, byte[] token, CancellationToken ct)
    {
        var expected = await credentialCache.GetCredentialAsync(ServiceCredentialPurpose.ProductInvitation, client, ct);
        return !expected.IsError && CryptographicOperations.FixedTimeEquals(token, Encoding.UTF8.GetBytes(expected.Value));
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.ContentType = "application/json; charset=utf-8";
        var problem = new Problem("invalid_client", Context.TraceIdentifier);
        await JsonSerializer.SerializeAsync(
            Response.Body,
            problem,
            ContractJson.Default.Problem,
            Context.RequestAborted);
    }

    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        Response.ContentType = "application/json; charset=utf-8";
        var problem = new Problem("invalid_client", Context.TraceIdentifier);
        await JsonSerializer.SerializeAsync(
            Response.Body,
            problem,
            ContractJson.Default.Problem,
            Context.RequestAborted);
    }

    private static ServiceCredentialPurpose? ResolveRequiredPurpose(PathString path)
    {
        if (path.StartsWithSegments("/api/v1/signals", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/api/v2/event-applications", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/api/v2/review-responses", StringComparison.OrdinalIgnoreCase))
        {
            return ServiceCredentialPurpose.ProductSignal;
        }

        if (path.StartsWithSegments("/api/v1/status", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/api/v1/snapshot", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/api/v1/sessions/terminate", StringComparison.OrdinalIgnoreCase))
        {
            return ServiceCredentialPurpose.StatusQuery;
        }

        return null;
    }

    private static string? ExtractCredential(HttpRequest request)
    {
        var auth = request.Headers.Authorization.ToString();
        if (!string.IsNullOrWhiteSpace(auth)
            && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var bearer = auth[7..].Trim();
            return string.IsNullOrEmpty(bearer) ? null : bearer;
        }

        var header = request.Headers[ServiceKeyHeaderName].ToString().Trim();
        return string.IsNullOrEmpty(header) ? null : header;
    }
}
