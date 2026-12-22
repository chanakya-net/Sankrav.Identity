using Azure.Core;
using Azure.Identity;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Admin;

/// <summary>Each Admin login uses its own Azure identity if one is set, otherwise the password in its connection string.</summary>
internal static class AdminDatabases
{
    internal static void Register(IServiceCollection services, IConfiguration config)
    {
        services.AddSingleton(_ => Open(config, "IdentityDb") ?? throw new InvalidOperationException("Missing Admin DB."));
        services.AddKeyedSingleton("operator-auth", (_, _) => Open(config, "OperatorAuthenticationDb")
            ?? throw new InvalidOperationException("Missing operator authentication DB."));
        foreach (var (key, name) in new[] { ("enrollment", "OperatorEnrollmentDb"), ("case-custody", "CaseCustodyDb") })
        {
            if (config.GetConnectionString(name) is { Length: > 0 })
            {
                services.AddKeyedSingleton(key, (_, _) => Open(config, name)!);
            }
        }
    }

    private static NpgsqlDataSource? Open(IConfiguration config, string name)
    {
        if (config.GetConnectionString(name) is not { Length: > 0 } connection)
        {
            return null;
        }
        var builder = new NpgsqlDataSourceBuilder(connection);
        if (Identity(config, name) is { } identity)
        {
            EntraDatabaseLogin.Enable(builder, identity);
        }
        return builder.Build();
    }

    internal static TokenCredential? Identity(IConfiguration config, string name) =>
        config[$"DatabaseIdentities:{name}"] is { Length: > 0 } clientId
            ? new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(clientId))
            : null;
}
