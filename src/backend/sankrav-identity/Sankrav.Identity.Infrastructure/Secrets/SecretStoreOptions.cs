namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class SecretStoreOptions
{
    public const string SectionName = "SecretStore";

    public string Provider { get; set; } = string.Empty;
    public string LocalStorePath { get; set; } = string.Empty;
    public string? ProductVaultUri { get; set; }
    public string? KeyVaultUri { get; set; }
    public string ActiveSigningKeyId { get; set; } = string.Empty;
    public IReadOnlyList<string> ValidationSigningKeyIds { get; set; } = [];
    public string ActiveEncryptionKeyId { get; set; } = string.Empty;
    public string ActiveDataProtectionKeyId { get; set; } = string.Empty;
    public string HealthProbeSecretName { get; set; } = "identity--health-probe";
}
