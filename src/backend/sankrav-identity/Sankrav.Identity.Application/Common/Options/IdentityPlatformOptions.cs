namespace Sankrav.Identity.Application.Common.Options;

public sealed class IdentityPlatformOptions
{
    public const string SectionName = "IdentityPlatform";

    public string IssuerUri { get; set; } = string.Empty;
    public string ComponentName { get; set; } = "host";
    public string DeploymentName { get; set; } = string.Empty;
    public string ReleaseVersion { get; set; } = "0.1.0";
    public string ExpectedMigrationId { get; set; } = string.Empty;
    public int ReadinessCacheSeconds { get; set; } = 5;
    public int HostDbPoolMaxSize { get; set; } = 20;
    public int WorkerDbPoolMaxSize { get; set; } = 4;
    public int DbContextPoolSize { get; set; } = 8;
    public bool RequireKeyRing { get; set; } = true;
    public bool RequireSigningKeys { get; set; } = true;
    public bool ExposeInternalEndpoints { get; set; }
    public string DatabaseSslMode { get; set; } = "VerifyFull";
    public string DatabaseConnectionSecretName { get; set; } = string.Empty;
    public bool UseEntraDatabaseAuth { get; set; }
    public string OtlpEndpoint { get; set; } = string.Empty;
    public IReadOnlyList<string> TrustedProxyCidrs { get; set; } = [];
    public IReadOnlyList<string> AllowedInternalAdminPrincipals { get; set; } = ["host"];
}
