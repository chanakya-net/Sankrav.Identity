using System.Globalization;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Middleware;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Oidc;

namespace Sankrav.Identity.Host.Endpoints;

internal static class OidcMetadataEndpoints
{
    public static void UseCodeBatchGuard(WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            if (string.Equals(
                context.Request.Path.Value?.TrimEnd('/'),
                "/connect/authorize",
                StringComparison.OrdinalIgnoreCase))
            {
                var batch = context.RequestServices.GetRequiredService<OidcRequestStoreContext>();
                context.Response.OnStarting(() =>
                {
                    if (batch.StagedAuthorization is not null
                        && !batch.CodeBatchCommitted
                        && context.Response.StatusCode is >= 300 and < 400)
                    {
                        throw new InvalidOperationException(
                            "Cannot issue authorization redirect before the code batch is committed.");
                    }

                    return Task.CompletedTask;
                });
            }

            await next();
        });
    }

    public static void MapOidcMetadata(WebApplication app)
    {
        // Cached discovery document and JWKS from memory (0 database round trips per Stage 4 PM1 / PM3).
        app.MapGet("/.well-known/openid-configuration", (
            HttpContext ctx,
            CachedDiscoveryDocumentService discovery,
            IOptions<OidcServerOptions> oidcOptions) =>
        {
            SetMetadataCacheControl(ctx, oidcOptions.Value.JwksCacheSeconds);
            var bytes = discovery.GetDocumentBytes();
            return Results.Bytes(bytes, contentType: "application/json; charset=utf-8");
        });

        app.MapGet("/.well-known/jwks", (
            HttpContext ctx,
            ServerCredentials credentials,
            IOptions<OidcServerOptions> oidcOptions) =>
        {
            IdentityTelemetry.OidcJwksRequestCounter.Add(1);
            if (!credentials.TryGetJwksBytes(out var bytes))
            {
                IdentityTelemetry.OidcKeyMissCounter.Add(1);
                var mapped = ProtocolErrorMapper.MapOAuthError(
                    ProtocolErrorMapper.Unavailable,
                    ctx.TraceIdentifier);
                return Results.Json(
                    mapped.Problem,
                    ContractJson.Default.Problem,
                    statusCode: mapped.HttpStatusCode);
            }

            SetMetadataCacheControl(ctx, oidcOptions.Value.JwksCacheSeconds);
            return Results.Bytes(bytes, contentType: "application/json; charset=utf-8");
        });

        app.MapGet("/.well-known/event-jwks", async (
            HttpContext ctx,
            EventJwksCache eventJwks,
            IOptions<SessionsEventsOptions> eventsOptions,
            CancellationToken ct) =>
        {
            var bytes = await eventJwks.GetJwksBytesAsync(ct);
            SetMetadataCacheControl(ctx, eventsOptions.Value.EventJwksCacheSeconds);
            return Results.Bytes(bytes, contentType: "application/json; charset=utf-8");
        });
    }

    private static void SetMetadataCacheControl(HttpContext ctx, int seconds)
    {
        var maxAge = Math.Max(0, seconds);
        ctx.Items[SecurityHeadersMiddleware.MetadataCacheControlItemKey] =
            string.Concat("public, max-age=", maxAge.ToString(CultureInfo.InvariantCulture));
    }
}
