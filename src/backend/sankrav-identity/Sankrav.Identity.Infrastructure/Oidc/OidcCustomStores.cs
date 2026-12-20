using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Core;
using OpenIddict.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed class CachedOpenIddictApplicationStore(
    IMemoryCache cache,
    IOpenIddictEntityFrameworkCoreContext context,
    IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options,
    OidcRequestClientRegistry registry)
    : OpenIddictEntityFrameworkCoreApplicationStore(cache, context, options)
{
    public override async ValueTask<OpenIddictEntityFrameworkCoreApplication?> FindByClientIdAsync(
        string identifier,
        CancellationToken cancellationToken)
    {
        var registration = await registry.FindByClientIdAsync(identifier, cancellationToken);
        return registration is null ? null : MapApplication(registration);
    }

    public override async ValueTask<OpenIddictEntityFrameworkCoreApplication?> FindByIdAsync(
        string identifier,
        CancellationToken cancellationToken)
    {
        var registration = await registry.FindByApplicationIdAsync(identifier, cancellationToken);
        return registration is null ? null : MapApplication(registration);
    }

    private static OpenIddictEntityFrameworkCoreApplication MapApplication(ClientRegistration reg)
    {
        var perms = new List<string>(5 + reg.Scopes.Length)
        {
            "ept:authorization",
            "ept:token",
            "ept:end_session",
            "gt:authorization_code",
            "rst:code",
        };
        foreach (var scope in reg.Scopes)
        {
            perms.Add($"scp:{scope}");
        }

        return new OpenIddictEntityFrameworkCoreApplication
        {
            Id = reg.ApplicationId,
            ApplicationType = string.Equals(reg.Platform, "web", StringComparison.Ordinal) ? "web" : "native",
            ClientId = reg.ClientId,
            ClientType = reg.ClientType,
            ConsentType = OpenIddictConstants.ConsentTypes.Implicit,
            DisplayName = reg.DisplayName,
            RedirectUris = ClientRegistryCache.SerializeStringArray(reg.RedirectUris),
            PostLogoutRedirectUris = ClientRegistryCache.SerializeStringArray(reg.LogoutUris),
            Permissions = ClientRegistryCache.SerializeStringArray([.. perms]),
            Requirements = "[\"ft:pkce\"]",
        };
    }
}

public sealed class SecretStoreApplicationManager(
    IOpenIddictApplicationCache<OpenIddictEntityFrameworkCoreApplication> cache,
    ILogger<OpenIddictApplicationManager<OpenIddictEntityFrameworkCoreApplication>> logger,
    IOptionsMonitor<OpenIddictCoreOptions> options,
    IOpenIddictApplicationStore<OpenIddictEntityFrameworkCoreApplication> store,
    OidcRequestClientRegistry registry,
    ClientSecretCache secretCache)
    : OpenIddictApplicationManager<OpenIddictEntityFrameworkCoreApplication>(cache, logger, options, store)
{
    public override ValueTask<OpenIddictEntityFrameworkCoreApplication?> FindByClientIdAsync(
        string identifier, CancellationToken cancellationToken = default) =>
        registry.Accepted is { } validated && string.Equals(validated.ClientId, identifier, StringComparison.Ordinal)
            ? Store.FindByClientIdAsync(identifier, cancellationToken)
            : base.FindByClientIdAsync(identifier, cancellationToken);

    public override ValueTask<OpenIddictEntityFrameworkCoreApplication?> FindByIdAsync(
        string identifier, CancellationToken cancellationToken = default) =>
        registry.Accepted is { } validated && string.Equals(validated.ApplicationId, identifier, StringComparison.Ordinal)
            ? Store.FindByIdAsync(identifier, cancellationToken)
            : base.FindByIdAsync(identifier, cancellationToken);

    public override async ValueTask<bool> ValidateClientSecretAsync(
        OpenIddictEntityFrameworkCoreApplication application,
        string secret,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(application);
        if (string.IsNullOrWhiteSpace(application.ClientId))
        {
            return false;
        }

        var reg = (await registry.FindForAdmissionAsync(application.ClientId, cancellationToken))?.Registration;
        if (reg is null || !reg.IsConfidential || reg.Disabled)
        {
            return false;
        }

        return await secretCache.VerifyAsync(reg.KeyReferences, secret, cancellationToken);
    }
}

public sealed class OidcAuthorizationStore(
    IMemoryCache cache,
    IOpenIddictEntityFrameworkCoreContext context,
    IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options,
    OidcRequestStoreContext batch,
    IHttpContextAccessor accessor)
    : OpenIddictEntityFrameworkCoreAuthorizationStore(cache, context, options)
{
    public override async ValueTask<OpenIddictEntityFrameworkCoreAuthorization?> FindByIdAsync(
        string identifier,
        CancellationToken cancellationToken)
    {
        if (batch.LoadedAuthorization is not null
            && string.Equals(batch.LoadedAuthorization.Id, identifier, StringComparison.Ordinal))
        {
            return batch.LoadedAuthorization;
        }

        return await base.FindByIdAsync(identifier, cancellationToken);
    }

    public override async ValueTask SetApplicationIdAsync(
        OpenIddictEntityFrameworkCoreAuthorization authorization,
        string? identifier,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        if (string.IsNullOrEmpty(identifier))
        {
            authorization.Application = null;
            return;
        }

        var db = await Context.GetDbContextAsync(cancellationToken);
        authorization.Application = OidcEntityTracker.ResolveTrackedApplication(
            db,
            new OpenIddictEntityFrameworkCoreApplication { Id = identifier },
            identifier);
    }

    public override async ValueTask CreateAsync(
        OpenIddictEntityFrameworkCoreAuthorization authorization,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        var path = accessor.HttpContext?.Request.Path;
        if (!OidcEntityTracker.IsEndpointPath(path, "/connect/authorize")
            || authorization.Type != OpenIddictConstants.AuthorizationTypes.AdHoc)
        {
            await base.CreateAsync(authorization, cancellationToken);
            return;
        }

        if (batch.StagedAuthorization is not null)
        {
            throw new InvalidOperationException("Duplicate authorization grant in request batch.");
        }

        var db = await Context.GetDbContextAsync(cancellationToken);
        if (!string.IsNullOrWhiteSpace(batch.IssuingSessionId))
        {
            authorization.Properties = OidcEntityTracker.MergeSessionIdProperty(
                authorization.Properties,
                batch.IssuingSessionId);
        }

        OidcEntityTracker.NormalizeApplicationReference(db, authorization);
        db.Add(authorization);
        batch.StagedAuthorization = authorization;
    }

    public override async ValueTask UpdateAsync(
        OpenIddictEntityFrameworkCoreAuthorization authorization,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        if (OidcEntityTracker.IsEndpointPath(accessor.HttpContext?.Request.Path, "/connect/token")
            && authorization.Status == OpenIddictConstants.Statuses.Revoked
            && batch.LoadedAuthorization is not null
            && string.Equals(batch.LoadedAuthorization.Id, authorization.Id, StringComparison.Ordinal))
        {
            await batch.RevokeReplayAsync(authorization.Id!, cancellationToken);
            return;
        }

        await base.UpdateAsync(authorization, cancellationToken);
    }
}

public sealed class OidcTokenStore(
    IMemoryCache cache,
    IOpenIddictEntityFrameworkCoreContext context,
    IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options,
    OidcRequestStoreContext batch,
    IHttpContextAccessor accessor)
    : OpenIddictEntityFrameworkCoreTokenStore(cache, context, options)
{
    public override async ValueTask<OpenIddictEntityFrameworkCoreToken?> FindByIdAsync(
        string identifier,
        CancellationToken cancellationToken)
    {
        if (OidcEntityTracker.IsEndpointPath(accessor.HttpContext?.Request.Path, "/connect/token"))
        {
            return await batch.LoadTokenForRedemptionAsync(identifier, cancellationToken, byReferenceId: false);
        }

        return await base.FindByIdAsync(identifier, cancellationToken);
    }

    public override async ValueTask<OpenIddictEntityFrameworkCoreToken?> FindByReferenceIdAsync(
        string identifier,
        CancellationToken cancellationToken)
    {
        var path = accessor.HttpContext?.Request.Path;
        if (OidcEntityTracker.IsEndpointPath(path, "/connect/token"))
        {
            return await batch.LoadTokenForRedemptionAsync(identifier, cancellationToken, byReferenceId: true);
        }

        if (OidcEntityTracker.IsEndpointPath(path, "/connect/authorize")
            && batch.StagedCode is not null
            && !batch.CodeBatchCommitted)
        {
            // ReferenceId uniqueness is enforced atomically by the unique index IX_OpenIddictTokens_ReferenceId on INSERT.
            return null;
        }

        return await base.FindByReferenceIdAsync(identifier, cancellationToken);
    }

    public override async ValueTask SetApplicationIdAsync(
        OpenIddictEntityFrameworkCoreToken token,
        string? identifier,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (string.IsNullOrEmpty(identifier))
        {
            token.Application = null;
            return;
        }

        var db = await Context.GetDbContextAsync(cancellationToken);
        token.Application = OidcEntityTracker.ResolveTrackedApplication(
            db,
            new OpenIddictEntityFrameworkCoreApplication { Id = identifier },
            identifier);
    }

    public override ValueTask SetAuthorizationIdAsync(
        OpenIddictEntityFrameworkCoreToken token,
        string? identifier,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (!string.IsNullOrEmpty(identifier)
            && batch.StagedAuthorization is not null
            && string.Equals(batch.StagedAuthorization.Id, identifier, StringComparison.Ordinal))
        {
            token.Authorization = batch.StagedAuthorization;
            return ValueTask.CompletedTask;
        }

        return base.SetAuthorizationIdAsync(token, identifier, cancellationToken);
    }

    public override async ValueTask CreateAsync(
        OpenIddictEntityFrameworkCoreToken token,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (batch.StagedAuthorization is null)
        {
            await base.CreateAsync(token, cancellationToken);
            return;
        }

        if (batch.StagedCode is not null
            || token.Type != OpenIddictConstants.TokenTypeIdentifiers.Private.AuthorizationCode
            || token.Authorization != batch.StagedAuthorization)
        {
            throw new InvalidOperationException("Unexpected authorization code creation order.");
        }

        batch.StagedCode = token;
    }

    public override async ValueTask UpdateAsync(
        OpenIddictEntityFrameworkCoreToken token,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (batch.StagedCode is not null && ReferenceEquals(token, batch.StagedCode))
        {
            var db = await Context.GetDbContextAsync(cancellationToken);
            if (batch.CodeBatchCommitted
                || string.IsNullOrEmpty(token.Payload)
                || db.Entry(batch.StagedAuthorization!).State != EntityState.Added
                || token.Authorization != batch.StagedAuthorization)
            {
                throw new InvalidOperationException("Incomplete authorization code batch.");
            }

            if (!string.IsNullOrWhiteSpace(batch.IssuingSessionId))
            {
                token.Properties = OidcEntityTracker.MergeSessionIdProperty(
                    token.Properties,
                    batch.IssuingSessionId);
            }

            OidcEntityTracker.NormalizeApplicationReference(db, token);
            await base.CreateAsync(token, cancellationToken);
            batch.CodeBatchCommitted = true;
            return;
        }

        if (OidcEntityTracker.IsEndpointPath(accessor.HttpContext?.Request.Path, "/connect/token")
            && token.Status == OpenIddictConstants.Statuses.Redeemed
            && batch.LoadedToken is not null
            && string.Equals(batch.LoadedToken.Id, token.Id, StringComparison.Ordinal))
        {
            var consumed = await batch.ConsumeAndBindAsync(token, cancellationToken);
            if (!consumed)
            {
                throw new OpenIddictExceptions.ConcurrencyException(
                    "The authorization code could not be atomically consumed.");
            }

            return;
        }

        await base.UpdateAsync(token, cancellationToken);
    }

    public override async ValueTask<long> RevokeByAuthorizationIdAsync(
        string identifier,
        CancellationToken cancellationToken)
    {
        if (OidcEntityTracker.IsEndpointPath(accessor.HttpContext?.Request.Path, "/connect/token"))
        {
            return await batch.RevokeReplayAsync(identifier, cancellationToken);
        }

        return await base.RevokeByAuthorizationIdAsync(identifier, cancellationToken);
    }
}

internal static class OidcEntityTracker
{
    public static bool IsEndpointPath(PathString? path, string expected) =>
        path is { HasValue: true, Value: { } value }
        && string.Equals(value.TrimEnd('/'), expected, StringComparison.OrdinalIgnoreCase);

    public static void NormalizeApplicationReference(
        DbContext db,
        OpenIddictEntityFrameworkCoreAuthorization authorization)
    {
        if (authorization.Application is not { Id: { } id })
        {
            return;
        }

        authorization.Application = ResolveTrackedApplication(db, authorization.Application, id);
    }

    public static void NormalizeApplicationReference(
        DbContext db,
        OpenIddictEntityFrameworkCoreToken token)
    {
        if (token.Application is not { Id: { } id })
        {
            return;
        }

        token.Application = ResolveTrackedApplication(db, token.Application, id);
    }

    public static OpenIddictEntityFrameworkCoreApplication ResolveTrackedApplication(
        DbContext db,
        OpenIddictEntityFrameworkCoreApplication candidate,
        string id)
    {
        var existing = db.Set<OpenIddictEntityFrameworkCoreApplication>().Local
            .FirstOrDefault(a => string.Equals(a.Id, id, StringComparison.Ordinal));
        if (existing is not null)
        {
            return existing;
        }

        db.Attach(candidate);
        return candidate;
    }

    public static string MergeSessionIdProperty(string? existingJson, string sessionId)
    {
        Dictionary<string, object?> map = string.IsNullOrWhiteSpace(existingJson)
            ? [with(StringComparer.Ordinal)]
            : System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object?>>(existingJson)
              ?? [with(StringComparer.Ordinal)];
        map["sankrav_sid"] = sessionId;
        return System.Text.Json.JsonSerializer.Serialize(map);
    }
}
