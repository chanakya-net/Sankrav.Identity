using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed class SigningRegistrySnapshot
{
    internal SigningRegistrySnapshot(IReadOnlyList<KeyReferenceRecord> records, SecretStoreOptions settings)
    {
        Records = records;
        Settings = settings;
        Selection = SigningKeyRegistrySql.ResolveKeyOrder(records, settings);
    }

    internal IReadOnlyList<KeyReferenceRecord> Records { get; }
    internal SecretStoreOptions Settings { get; }
    internal (List<string> Ordered, HashSet<string> Denied, KeyReferenceRecord? Active) Selection { get; }
    public IReadOnlySet<string> Denied => Selection.Denied;
    public string? Active => Selection.Active?.KeyId;
    public int PublishedKeyCount => Selection.Ordered.Count;

    // Verification writes its own timestamp. Only compare inputs to key selection, in registry query order.
    public bool Matches(SigningRegistrySnapshot? other) =>
        other is not null
        && Settings.ActiveSigningKeyId == other.Settings.ActiveSigningKeyId
        && Settings.ActiveEncryptionKeyId == other.Settings.ActiveEncryptionKeyId
        && Settings.ValidationSigningKeyIds.SequenceEqual(other.Settings.ValidationSigningKeyIds, StringComparer.Ordinal)
        && Records.Select(Identity).SequenceEqual(other.Records.Select(Identity));

    private static (string Id, string Algorithm, SigningKeyState State, KeyReferenceTimestamps Times) Identity(KeyReferenceRecord key) =>
        (key.KeyId, key.Algorithm, key.State, new KeyReferenceTimestamps(
            key.CreatedAtUtc, key.StateChangedAtUtc, key.ActivatedAtUtc, key.RetiredAtUtc, key.DeniedAtUtc));
}
