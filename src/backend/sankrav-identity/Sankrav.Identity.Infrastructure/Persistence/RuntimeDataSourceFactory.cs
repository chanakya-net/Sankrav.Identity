using Azure.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Infrastructure.Persistence;

/// <summary>Builds the pooled database access shared by one running service from its live settings.</summary>
internal static class RuntimeDataSourceFactory
{
    public static NpgsqlDataSource Create(IServiceProvider services, DatabaseRoleKind roleKind)
    {
        var options = services.GetRequiredService<IOptions<IdentityPlatformOptions>>().Value;
        var boundedConnection = ConnectionStringPolicy.ApplyRuntimeBounds(
            ResolveConnectionString(services, options),
            roleKind,
            options);
        var builder = new NpgsqlDataSourceBuilder(boundedConnection);
        if (options.UseEntraDatabaseAuth)
        {
            EntraDatabaseLogin.Enable(builder, new DefaultAzureCredential());
        }

        return builder.Build();
    }

    private static string ResolveConnectionString(IServiceProvider services, IdentityPlatformOptions options)
    {
        var rawConnection = services.GetRequiredService<IConfiguration>().GetConnectionString("IdentityDb");
        if (string.IsNullOrWhiteSpace(rawConnection)
            && !string.IsNullOrWhiteSpace(options.DatabaseConnectionSecretName))
        {
            var secretStore = services.GetRequiredService<ISecretStore>();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var secretResult = secretStore.GetSecretAsync(
                options.DatabaseConnectionSecretName,
                timeout.Token).GetAwaiter().GetResult();
            rawConnection = secretResult.IsError ? null : secretResult.Value;
        }

        return string.IsNullOrWhiteSpace(rawConnection)
            ? throw new InvalidOperationException(
                "ConnectionStrings:IdentityDb or IdentityPlatform:DatabaseConnectionSecretName is required.")
            : rawConnection;
    }
}
