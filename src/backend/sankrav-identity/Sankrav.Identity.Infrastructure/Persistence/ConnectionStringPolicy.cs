using Npgsql;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Infrastructure.Persistence;

public static class ConnectionStringPolicy
{
    public const int DefaultMaxAutoPrepare = 32;
    public const int DefaultAutoPrepareMinUsages = 2;
    public const int DefaultKeepaliveSeconds = 30;

    public static string ApplyRuntimeBounds(
        string rawConnectionString,
        DatabaseRoleKind roleKind,
        IdentityPlatformOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawConnectionString);
        ArgumentNullException.ThrowIfNull(options);

        var builder = new NpgsqlConnectionStringBuilder(rawConnectionString);
        var maxPoolSize = roleKind == DatabaseRoleKind.WorkerRuntime
            ? Math.Max(1, options.WorkerDbPoolMaxSize)
            : Math.Max(1, options.HostDbPoolMaxSize);

        builder.Pooling = true;
        builder.MaxPoolSize = maxPoolSize;
        // Npgsql 11.0.0 can throw a plain Exception on a later read when the database refuses a query while it is
        // being auto-prepared. That stops the Worker, which gains little from preparing its few background queries.
        builder.MaxAutoPrepare = roleKind == DatabaseRoleKind.WorkerRuntime ? 0 : DefaultMaxAutoPrepare;
        builder.AutoPrepareMinUsages = DefaultAutoPrepareMinUsages;
        builder.KeepAlive = DefaultKeepaliveSeconds;
        builder.IncludeErrorDetail = false;
        builder.SslMode = ParseSslMode(options.DatabaseSslMode);
        return builder.ConnectionString;
    }

    private static SslMode ParseSslMode(string? configured) =>
        Enum.TryParse<SslMode>(configured, ignoreCase: true, out var parsed)
            ? parsed
            : SslMode.VerifyFull;
}
