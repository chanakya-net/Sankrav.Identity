using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Domain.Entities;

public sealed record KeyReferenceTimestamps(
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? StateChangedAtUtc,
    DateTimeOffset? ActivatedAtUtc,
    DateTimeOffset? RetiredAtUtc,
    DateTimeOffset? DeniedAtUtc,
    DateTimeOffset? VerifiedAtUtc = null);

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
    public DateTimeOffset? ActivatedAtUtc { get; private set; }
    public DateTimeOffset? RetiredAtUtc { get; private set; }
    public DateTimeOffset? DeniedAtUtc { get; private set; }
    public DateTimeOffset? VerifiedAtUtc { get; private set; }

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
            ActivatedAtUtc = state == SigningKeyState.Current ? createdAtUtc : null,
            RetiredAtUtc = state == SigningKeyState.Previous ? createdAtUtc : null,
            DeniedAtUtc = state == SigningKeyState.Denied ? createdAtUtc : null,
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
        if (nextState == SigningKeyState.Current && ActivatedAtUtc is null)
        {
            ActivatedAtUtc = nowUtc;
        }
        else if (nextState == SigningKeyState.Previous && RetiredAtUtc is null)
        {
            RetiredAtUtc = nowUtc;
        }
        else if (nextState == SigningKeyState.Denied && DeniedAtUtc is null)
        {
            DeniedAtUtc = nowUtc;
        }

        return Result.Success;
    }

    public static KeyReferenceRecord Hydrate(
        string keyId,
        string algorithm,
        SigningKeyState state,
        KeyReferenceTimestamps timestamps)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(timestamps);
        return new KeyReferenceRecord
        {
            KeyId = keyId.Trim(),
            Algorithm = string.IsNullOrWhiteSpace(algorithm) ? "RS256" : algorithm.Trim(),
            State = state,
            CreatedAtUtc = timestamps.CreatedAtUtc,
            StateChangedAtUtc = timestamps.StateChangedAtUtc ?? timestamps.CreatedAtUtc,
            ActivatedAtUtc = timestamps.ActivatedAtUtc,
            RetiredAtUtc = timestamps.RetiredAtUtc,
            DeniedAtUtc = timestamps.DeniedAtUtc,
            VerifiedAtUtc = timestamps.VerifiedAtUtc,
        };
    }

    private static bool LooksLikePrivateMaterial(string candidate) =>
        candidate.Contains("PRIVATE KEY", StringComparison.OrdinalIgnoreCase)
        || candidate.Contains("BEGIN RSA", StringComparison.OrdinalIgnoreCase)
        || candidate.Contains('\n')
        || candidate.Length > 128;
}
