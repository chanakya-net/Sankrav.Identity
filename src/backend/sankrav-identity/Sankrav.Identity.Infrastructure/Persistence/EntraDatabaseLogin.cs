using Azure.Core;
using Npgsql;

namespace Sankrav.Identity.Infrastructure.Persistence;

/// <summary>Signs in to Azure PostgreSQL with short-lived Microsoft Entra tokens instead of a stored password.</summary>
public static class EntraDatabaseLogin
{
    private static readonly string[] Scopes = ["https://ossrdbms-aad.database.windows.net/.default"];

    // Azure credentials return cached tokens until five minutes before expiry, so asking more often than that
    // keeps every new connection on a valid token without extra traffic.
    private static readonly TimeSpan SuccessRefresh = TimeSpan.FromMinutes(4);
    private static readonly TimeSpan FailureRefresh = TimeSpan.FromSeconds(5);

    public static void Enable(NpgsqlDataSourceBuilder builder, TokenCredential credential)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(credential);
        builder.UsePeriodicPasswordProvider(
            async (_, cancellationToken) =>
            {
                var token = await credential.GetTokenAsync(new TokenRequestContext(Scopes), cancellationToken);
                return token.Token;
            },
            SuccessRefresh,
            FailureRefresh);
    }
}
