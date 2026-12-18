using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Domain.Entities;

public sealed class KeyReferenceRecord
{
    private KeyReferenceRecord()
    {
    }

    public string KeyId { get; private set; } = string.Empty;
    public string Algorithm { get; private set; } = string.Empty;
    public SigningKeyState State { get; private set; }
    public DateTimeOffset CreatedAtUtc { get; private set; }
    public DateTimeOffset? StateChangedAtUtc { get; private set; }

    public static ErrorOr<KeyReferenceRecord> Create(
        string keyId,
        string algorithm,
        SigningKeyState state,
        DateTimeOffset createdAtUtc)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Errors.KeyCustody.KeyIdRequired;
        }

        if (LooksLikePrivateMaterial(keyId))
        {
            return Errors.KeyCustody.PrivateMaterialForbidden;
        }

        var normalizedAlgorithm = string.IsNullOrWhiteSpace(algorithm) ? "RS256" : algorithm.Trim();
        return new KeyReferenceRecord
        {
            KeyId = keyId.Trim(),
            Algorithm = normalizedAlgorithm,
            State = state,
            CreatedAtUtc = createdAtUtc,
            StateChangedAtUtc = createdAtUtc,
        };
    }

    public ErrorOr<Success> TransitionTo(SigningKeyState nextState, DateTimeOffset nowUtc)
    {
        // Signing keys roll forward only: a denied key can never be reinstated.
        if (State == SigningKeyState.Denied && nextState != SigningKeyState.Denied)
        {
            return Errors.KeyCustody.KeyRevoked;
        }

        State = nextState;
        StateChangedAtUtc = nowUtc;
        return Result.Success;
    }

    private static bool LooksLikePrivateMaterial(string candidate) =>
        candidate.Contains("PRIVATE KEY", StringComparison.OrdinalIgnoreCase)
        || candidate.Contains("BEGIN RSA", StringComparison.OrdinalIgnoreCase)
        || candidate.Contains('\n')
        || candidate.Length > 128;
}
