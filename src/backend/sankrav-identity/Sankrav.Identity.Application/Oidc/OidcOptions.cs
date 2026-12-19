namespace Sankrav.Identity.Application.Oidc;

public sealed class OidcServerOptions
{
    public const string SectionName = "OidcServer";

    public int AuthorizationCodeLifetimeSeconds { get; set; } = 300;
    public int IdTokenLifetimeSeconds { get; set; } = 300;
    public int ClockToleranceSeconds { get; set; } = 60;
    public int KeyRotationIntervalDays { get; set; } = 90;
    public int KeyOverlapHours { get; set; } = 24;
    public int JwksCacheSeconds { get; set; } = 300;
    public int ClientCacheMaxEntries { get; set; } = 256;
    public int ClientCacheTtlSeconds { get; set; } = 30;
    public int PruningIntervalSeconds { get; set; } = 60;
    public int PruningBatchSize { get; set; } = 500;
    public bool EnableRegistryNotifications { get; set; } = true;
}
