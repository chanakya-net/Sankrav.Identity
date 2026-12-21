using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Oidc;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sankrav.Identity.Host.Oidc;

internal sealed class ValidateTokenGrantHandler(
    OidcRequestClientRegistry registry,
    OidcRequestStoreContext storeContext)
    : IOpenIddictServerHandler<ValidateTokenRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
            .UseScopedHandler<ValidateTokenGrantHandler>()
            .SetOrder(int.MinValue + 1000)
            .Build();

    public async ValueTask HandleAsync(ValidateTokenRequestContext context)
    {
        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        storeContext.RequestTraceId = http?.TraceIdentifier ?? "unavailable";
        if (http is not null)
        {
            http.Items[OidcHttpContextKeys.RedemptionStartedTicks] = Stopwatch.GetTimestamp();
        }

        if (!string.Equals(context.Request.GrantType, GrantTypes.AuthorizationCode, StringComparison.Ordinal))
        {
            context.Reject(
                error: Errors.UnsupportedGrantType,
                description: "Only authorization_code is supported.");
            return;
        }

        if (string.IsNullOrWhiteSpace(context.ClientId))
        {
            context.Reject(error: Errors.InvalidClient, description: "Client identifier is required.");
            return;
        }

        var admission = await registry.FindForAdmissionAsync(context.ClientId, context.CancellationToken);
        var client = admission?.Registration;
        if (client is null)
        {
            context.Reject(error: Errors.InvalidClient, description: "Unknown client.");
            return;
        }

        // Only registered client IDs enter telemetry and store state (bounded metric cardinality).
        storeContext.RequestClientId = client.ClientId;

        if (client.Disabled || admission!.EmergencyStop)
        {
            IdentityTelemetry.OidcDisabledClientCounter.Add(
                1,
                new KeyValuePair<string, object?>("client_id", client.ClientId),
                new KeyValuePair<string, object?>("endpoint", "token"));
            if (http is not null)
            {
                http.Items[OidcHttpContextKeys.ProtocolErrorCode] = ProtocolErrorMapper.Unavailable;
            }

            context.Reject(error: "client_disabled", description: "Client is disabled.");
            return;
        }

        if (!client.IsConfidential && !string.IsNullOrEmpty(context.ClientSecret))
        {
            context.Reject(error: Errors.InvalidClient, description: "Public clients must not send a client secret.");
            return;
        }

        storeContext.ClientRevision = admission!.Revision;
        registry.Accepted = client;
        if (http is not null)
        {
            http.Items[OidcHttpContextKeys.ValidatedClient] = client;
        }
    }
}

internal sealed class ApplyTokenErrorEnvelopeHandler(OidcRequestStoreContext storeContext)
    : IOpenIddictServerHandler<ApplyTokenResponseContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyTokenResponseContext>()
            .UseScopedHandler<ApplyTokenErrorEnvelopeHandler>()
            .SetOrder(int.MinValue + 1000)
            .Build();

    public async ValueTask HandleAsync(ApplyTokenResponseContext context)
    {
        var http = context.Transaction.GetHttpRequest()?.HttpContext;
        var metricClientId = storeContext.RequestClientId ?? "unknown";
        var elapsedMs = http is not null
            && http.Items.TryGetValue(OidcHttpContextKeys.RedemptionStartedTicks, out var ticksObj)
            && ticksObj is long startTicks
            ? Stopwatch.GetElapsedTime(startTicks).TotalMilliseconds
            : 0d;

        var oauthError = context.Response.Error ?? context.Error;
        if (string.IsNullOrEmpty(oauthError))
        {
            IdentityTelemetry.OidcRedemptionLatencyMs.Record(
                elapsedMs,
                new KeyValuePair<string, object?>("client_id", metricClientId));
            IdentityTelemetry.OidcTokenRedemptionCounter.Add(
                1,
                new KeyValuePair<string, object?>("client_id", metricClientId),
                new KeyValuePair<string, object?>("outcome", "success"));
            return;
        }

        var traceId = http?.TraceIdentifier ?? "unavailable";
        var rawError = http is not null
            && http.Items.TryGetValue(OidcHttpContextKeys.ProtocolErrorCode, out var overrideCode)
            && overrideCode is string custom
            ? custom
            : oauthError;

        if (string.Equals(oauthError, Errors.InvalidGrant, StringComparison.Ordinal)
            && !storeContext.ReplayRevoked)
        {
            if (storeContext.LoadedToken is { Status: "redeemed" }
                && storeContext.LoadedAuthorization?.Id is { } replayedAuthId)
            {
                await storeContext.RevokeReplayAsync(replayedAuthId, context.CancellationToken);
            }
            else if (storeContext.LoadedToken is { Status: "valid" })
            {
                await storeContext.InvalidateLoadedCodeAsync("invalid_redemption", context.CancellationToken);
            }
        }

        if (storeContext.ReplayRevoked)
        {
            IdentityTelemetry.OidcCodeReplayCounter.Add(
                1,
                new KeyValuePair<string, object?>("client_id", metricClientId));
        }

        var mapped = ProtocolErrorMapper.MapOAuthError(rawError, traceId);
        IdentityTelemetry.OidcRedemptionLatencyMs.Record(
            elapsedMs,
            new KeyValuePair<string, object?>("client_id", metricClientId));
        IdentityTelemetry.OidcTokenRedemptionCounter.Add(
            1,
            new KeyValuePair<string, object?>("client_id", metricClientId),
            new KeyValuePair<string, object?>("outcome", mapped.Problem.Code));

        if (http is not null)
        {
            http.Response.StatusCode = mapped.HttpStatusCode;
            http.Response.ContentType = "application/json; charset=utf-8";
            await using var writer = new Utf8JsonWriter(http.Response.Body);
            writer.WriteStartObject();
            writer.WriteString("error", mapped.OAuthError);
            writer.WriteString("code", mapped.Problem.Code);
            writer.WriteString("traceId", mapped.Problem.TraceId);
            writer.WriteEndObject();
            await writer.FlushAsync(context.CancellationToken);
            context.HandleRequest();
        }
    }
}

internal sealed class SuppressNonCodeTokenStorageHandler
    : IOpenIddictServerHandler<GenerateTokenContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
            .UseSingletonHandler<SuppressNonCodeTokenStorageHandler>()
            .SetOrder(OpenIddictServerHandlers.Protection.CreateTokenEntry.Descriptor.Order - 100)
            .Build();

    public ValueTask HandleAsync(GenerateTokenContext context)
    {
        // PM6: ID tokens and unused access tokens do not create DB token rows; only single-use codes do.
        if (context.TokenType is TokenTypeIdentifiers.IdentityToken
            or TokenTypeIdentifiers.AccessToken)
        {
            context.CreateTokenEntry = false;
            context.PersistTokenPayload = false;
        }

        return ValueTask.CompletedTask;
    }
}

internal sealed class NormalizeIdentityTokenHandler(IOptions<IdentityPlatformOptions> platformOptions)
    : IOpenIddictServerHandler<GenerateTokenContext>
{
    private static readonly HashSet<string> AllowedIdentityClaims =
    [
        with(StringComparer.Ordinal),
        "iss", "aud", "iat", "exp", "sub", "sid", "auth_time", "amr", "nonce", "security_revision",
        "email", "email_verified", "phone_number", "phone_number_verified", "name",
    ];

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
            .UseSingletonHandler<NormalizeIdentityTokenHandler>()
            .SetOrder(OpenIddictServerHandlers.Protection.GenerateIdentityModelToken.Descriptor.Order - 10)
            .Build();

    public ValueTask HandleAsync(GenerateTokenContext context)
    {
        if (!string.Equals(context.TokenType, TokenTypeIdentifiers.IdentityToken, StringComparison.Ordinal))
        {
            return ValueTask.CompletedTask;
        }

        var descriptor = context.SecurityTokenDescriptor;
        descriptor.TokenType = "JWT";
        var pinnedIssuer = platformOptions.Value.IssuerUri.TrimEnd('/');
        descriptor.Issuer = pinnedIssuer;

        var filtered = CollectAllowedClaims(descriptor);
        filtered["iss"] = pinnedIssuer;
        NormalizeAmrArray(filtered);
        NormalizeLongClaim(filtered, "auth_time");
        NormalizeLongClaim(filtered, "security_revision");
        NormalizeBoolClaim(filtered, "email_verified");
        NormalizeBoolClaim(filtered, "phone_number_verified");

        if (filtered.TryGetValue("aud", out var audObj) && audObj is string audStr)
        {
            descriptor.Audience = audStr;
        }

        descriptor.Claims = filtered;
        descriptor.Subject = null;
        return ValueTask.CompletedTask;
    }

    private static Dictionary<string, object> CollectAllowedClaims(SecurityTokenDescriptor descriptor)
    {
        var allTypes = new List<string>();
        var filtered = new Dictionary<string, object>(StringComparer.Ordinal);
        var amrList = new List<string>();

        if (descriptor.Subject is not null)
        {
            foreach (var claim in descriptor.Subject.Claims)
            {
                allTypes.Add(claim.Type);
                if (string.Equals(claim.Type, "amr", StringComparison.Ordinal))
                {
                    amrList.Add(claim.Value);
                }
                else if (AllowedIdentityClaims.Contains(claim.Type))
                {
                    filtered[claim.Type] = claim.Value;
                }
            }
        }

        if (descriptor.Claims is not null)
        {
            foreach (var pair in descriptor.Claims)
            {
                allTypes.Add(pair.Key);
                if (string.Equals(pair.Key, "amr", StringComparison.Ordinal))
                {
                    AddAmrValues(amrList, pair.Value);
                }
                else if (AllowedIdentityClaims.Contains(pair.Key))
                {
                    filtered[pair.Key] = pair.Value;
                }
            }
        }

        var guard = OidcClaimsBuilder.GuardClaimTypes(allTypes);
        if (guard.IsError)
        {
            throw new InvalidOperationException(guard.FirstError.Description);
        }

        if (amrList.Count > 0)
        {
            filtered["amr"] = amrList.Distinct(StringComparer.Ordinal).ToArray();
        }

        return filtered;
    }

    private static void AddAmrValues(List<string> target, object value)
    {
        if (value is string single && !string.IsNullOrWhiteSpace(single))
        {
            target.Add(single);
        }
        else if (value is IEnumerable<string> strings)
        {
            target.AddRange(strings.Where(s => !string.IsNullOrWhiteSpace(s)));
        }
        else if (value is IEnumerable<object> items)
        {
            target.AddRange(items.Select(x => x.ToString() ?? string.Empty).Where(s => !string.IsNullOrWhiteSpace(s)));
        }
    }

    private static void NormalizeAmrArray(Dictionary<string, object> claims)
    {
        if (!claims.TryGetValue("amr", out var raw))
        {
            return;
        }

        if (raw is string single)
        {
            claims["amr"] = new[] { single };
        }
        else if (raw is IEnumerable<object> items and not string[])
        {
            claims["amr"] = items.Select(x => x.ToString() ?? string.Empty)
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .ToArray();
        }
    }

    private static void NormalizeLongClaim(Dictionary<string, object> claims, string key)
    {
        if (claims.TryGetValue(key, out var raw)
            && raw is string text
            && long.TryParse(text, CultureInfo.InvariantCulture, out var number))
        {
            claims[key] = number;
        }
    }

    private static void NormalizeBoolClaim(Dictionary<string, object> claims, string key)
    {
        if (claims.TryGetValue(key, out var raw)
            && raw is string text
            && bool.TryParse(text, out var parsed))
        {
            claims[key] = parsed;
        }
    }
}
