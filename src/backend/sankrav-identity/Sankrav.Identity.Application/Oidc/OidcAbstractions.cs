using System.Security.Cryptography;
using ErrorOr;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Application.Oidc;

public interface ISubjectProvider
{
    string GetSubject(Guid accountId);
}

public sealed class ImmutableSubjectProvider : ISubjectProvider
{
    public string GetSubject(Guid accountId)
    {
        if (accountId == Guid.Empty)
        {
            throw new ArgumentException("Account ID must be non-empty.", nameof(accountId));
        }

        return accountId.ToString("D");
    }
}

public sealed record ProviderSession(
    string SessionId,
    DateTimeOffset AuthTimeUtc,
    IReadOnlyList<string> Amr);

public interface ISessionProvider
{
    ProviderSession IssueOrResume(
        Guid accountId,
        DateTimeOffset authTimeUtc,
        IReadOnlyList<string> amr,
        string? existingSessionId = null);
}

// Minimal Stage 4 provider session abstraction; replaced by durable session records in Stage 6.
public sealed class MinimalSessionProvider : ISessionProvider
{
    public ProviderSession IssueOrResume(
        Guid accountId,
        DateTimeOffset authTimeUtc,
        IReadOnlyList<string> amr,
        string? existingSessionId = null)
    {
        if (accountId == Guid.Empty)
        {
            throw new ArgumentException("Account ID must be non-empty.", nameof(accountId));
        }

        var normalizedAmr = amr
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(m => m.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (normalizedAmr.Length == 0)
        {
            throw new ArgumentException("At least one authentication method is required.", nameof(amr));
        }

        var sid = string.IsNullOrWhiteSpace(existingSessionId)
            ? GenerateSessionId()
            : existingSessionId.Trim();
        return new ProviderSession(sid, authTimeUtc, normalizedAmr);
    }

    public static string GenerateSessionId()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}

public sealed record ClientAdmission(ClientRegistration Registration, bool EmergencyStop, bool MandatoryMfa)
{
    public bool Invitations { get; init; }
    public bool BoundEnrollment { get; init; }
    public bool SignInAfterSetup { get; init; }
    public long Revision { get; init; }
    public string? RedemptionDigest { get; init; }

    /// <summary>The application accepts only the temporary account of its built-in test.</summary>
    public bool Testing { get; init; }
}

public interface IClientRegistryReader
{
    ValueTask<ClientAdmission?> FindForAdmissionAsync(string clientId, CancellationToken cancellationToken);
    ValueTask<ClientRegistration?> FindByClientIdAsync(string clientId, CancellationToken cancellationToken);
    ValueTask<ClientRegistration?> FindByApplicationIdAsync(string applicationId, CancellationToken cancellationToken);
    ValueTask<IReadOnlyList<ClientRegistration>> GetActiveClientsAsync(CancellationToken cancellationToken);
    ValueTask<string?> SelectServiceAsync(string purpose, string digest, CancellationToken cancellationToken);
    ValueTask<string?> FindCredentialOwnerAsync(string purpose, string digest, CancellationToken cancellationToken);
    ValueTask<bool> IsPostLogoutRedirectAllowedAsync(
        string postLogoutRedirectUri,
        string? clientId,
        CancellationToken cancellationToken);
    void Invalidate(string? clientId = null);
    Task RefreshAsync(CancellationToken cancellationToken);
}

public interface IClientRegistryAdmin
{
    Task<IReadOnlyList<ClientRegistration>> ListAsync(CancellationToken cancellationToken);
    Task<ErrorOr<ClientRegistration>> SetDisabledAsync(
        string clientId,
        bool disabled,
        string actor,
        string reason,
        CancellationToken cancellationToken);
}

public interface ISigningKeyManager
{
    Task<IReadOnlyList<KeyReferenceRecord>> ListKeysAsync(CancellationToken cancellationToken);
    Task<ErrorOr<KeyReferenceRecord>> RegisterNextKeyAsync(
        string keyId,
        CancellationToken cancellationToken,
        string? actor = null);
    Task<ErrorOr<KeyReferenceRecord>> PromoteNextKeyAsync(
        string keyId,
        CancellationToken cancellationToken,
        bool force = false,
        string? actor = null);
    Task<ErrorOr<KeyReferenceRecord>> RemoveRetiringKeyAsync(
        string keyId,
        CancellationToken cancellationToken,
        bool force = false,
        string? actor = null);
    Task<ErrorOr<KeyReferenceRecord>> DenyKeyAsync(
        string keyId,
        string? replacementKeyId,
        CancellationToken cancellationToken,
        string? actor = null);
}

public interface IOidcTokenPruner
{
    Task<int> PruneExpiredChunkAsync(int batchSize, CancellationToken cancellationToken);
}
