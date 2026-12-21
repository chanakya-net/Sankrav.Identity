using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using ErrorOr;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Host.Authentication;

public sealed class InternalServiceAuthenticationOptions : AuthenticationSchemeOptions;

/// <summary>
/// Short-TTL cache for internal service credentials so unauthenticated callers cannot force
/// per-request Azure Key Vault lookups.
/// </summary>
public sealed class InternalServiceCredentialCache(
    IServiceCredentialProvider credentials,
    TimeProvider clock) : Infrastructure.Oidc.IRegistryCredentialCache
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(60);
    private readonly ConcurrentDictionary<string, CachedEntry> _entries = new(StringComparer.Ordinal);

    public async Task<ErrorOr<string>> GetCredentialAsync(
        ServiceCredentialPurpose purpose,
        string principal,
        CancellationToken cancellationToken)
    {
        var key = $"{purpose}:{principal}";
        var now = clock.GetUtcNow();
        var version = credentials.RotationVersion;
        if (_entries.TryGetValue(key, out var cached) && cached.Version == version && cached.ExpiresAtUtc > now)
        {
            return cached.Result;
        }

        var fresh = await credentials.GetCredentialAsync(purpose, principal, cancellationToken);
        if (!fresh.IsError || fresh.FirstError.Code is Errors.KeyCustody.CredentialNotFoundCode or Errors.KeyCustody.VaultAccessDeniedCode)
        {
            var lifetime = fresh.IsError ? TimeSpan.FromSeconds(5) : CacheTtl;
            _entries[key] = new CachedEntry(fresh, now.Add(lifetime), version);
        }

        return fresh;
    }

    public void Clear() => _entries.Clear();

    private sealed record CachedEntry(ErrorOr<string> Result, DateTimeOffset ExpiresAtUtc, long Version);
}

public sealed class InternalServiceAuthenticationHandler(
    IOptionsMonitor<InternalServiceAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    InternalServiceCredentialCache credentialCache,
    IOptions<IdentityPlatformOptions> platformOptions)
    : AuthenticationHandler<InternalServiceAuthenticationOptions>(options, logger, encoder)
{
    public const string SchemeName = "InternalService";
    public const string KeyHeaderName = "X-Internal-Service-Key";
    public const string ScopeHeaderName = "X-Internal-Service-Scope";
    public const string PrincipalHeaderName = "X-Internal-Principal";
    public const string PlatformAdminPolicy = "InternalPlatformAdmin";
    public const string TestSinkPolicy = "InternalTestSink";
    public const string PlatformAdminScope = "platform-admin";
    public const string TestSinkScope = "test-sink";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return AuthenticateResult.NoResult();
        }

        var providedKey = Request.Headers[KeyHeaderName].ToString();
        if (string.IsNullOrWhiteSpace(providedKey))
        {
            return AuthenticateResult.NoResult();
        }

        var scope = Request.Headers[ScopeHeaderName].ToString().Trim();
        var purpose = scope switch
        {
            PlatformAdminScope => ServiceCredentialPurpose.PlatformAdmin,
            TestSinkScope => ServiceCredentialPurpose.TestSink,
            _ => (ServiceCredentialPurpose?)null,
        };

        if (purpose is null)
        {
            return AuthenticateResult.Fail("Unknown internal service scope.");
        }

        var principal = ResolveAllowedPrincipal(purpose.Value);
        if (principal is null)
        {
            return AuthenticateResult.Fail("Internal principal is not permitted.");
        }

        var expectedResult = await credentialCache.GetCredentialAsync(
            purpose.Value,
            principal,
            Context.RequestAborted);
        if (expectedResult.IsError)
        {
            return AuthenticateResult.Fail("Internal service credential is not configured.");
        }

        var providedBytes = Encoding.UTF8.GetBytes(providedKey);
        var expectedBytes = Encoding.UTF8.GetBytes(expectedResult.Value);
        if (!CryptographicOperations.FixedTimeEquals(providedBytes, expectedBytes))
        {
            return AuthenticateResult.Fail("Invalid internal service key.");
        }

        var actorName = purpose == ServiceCredentialPurpose.PlatformAdmin && !string.Equals(principal, "host", StringComparison.Ordinal)
            ? $"operator:{principal}"
            : $"service:{scope}";
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, actorName),
            new Claim("internal_scope", scope),
            new Claim("internal_principal", principal),
        };
        var identity = new ClaimsIdentity(claims, SchemeName);
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName);
        return AuthenticateResult.Success(ticket);
    }

    private string? ResolveAllowedPrincipal(ServiceCredentialPurpose purpose)
    {
        if (purpose == ServiceCredentialPurpose.TestSink)
        {
            return "host";
        }

        var requested = Request.Headers[PrincipalHeaderName].ToString().Trim();
        var candidate = string.IsNullOrWhiteSpace(requested) ? "host" : requested;
        foreach (var allowed in platformOptions.Value.AllowedInternalAdminPrincipals)
        {
            if (string.Equals(allowed, candidate, StringComparison.Ordinal))
            {
                return candidate;
            }
        }

        return null;
    }
}
