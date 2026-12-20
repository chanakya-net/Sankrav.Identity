using Microsoft.AspNetCore.Identity;
using Npgsql;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Admin;

internal sealed record OperatorAccount(Guid Id, string Name, Guid Version, string[] Grants, string[] ProductScopes)
{
    public override string ToString() => Name;
}

internal sealed class OperatorDirectory([FromKeyedServices("operator-auth")] NpgsqlDataSource database)
{
    private readonly PasswordHasher<string> _hasher = new();

    internal NpgsqlDataSource Database => database;

    internal async Task<(OperatorAccount? Account, long Step)> VerifyAsync(
        NpgsqlConnection connection, Login input, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT o.id,o.name,o.version,o.grants,o.product_scopes,f.password_hash,f.totp_secret
            FROM admin.operator_account o JOIN admin.operator_factor f ON f.operator_id=o.id
            WHERE o.name=$1 AND o.state='active' FOR SHARE OF o
            """;
        cmd.Parameters.AddWithValue(input.Name);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            // Perform equivalent password work for unknown names without using another operator's credentials.
            _ = _hasher.HashPassword("unknown", input.Password);
            return (null, 0);
        }
        var account = ReadAccount(reader);
        var password = _hasher.VerifyHashedPassword(account.Name, reader.GetString(5), input.Password);
        var valid = TotpAlgorithm.TryVerifyCode(reader.GetString(6), input.Code, now, null, out var step);
        return (valid && password != PasswordVerificationResult.Failed ? account : null, step);
    }

    private static OperatorAccount ReadAccount(NpgsqlDataReader reader) => new(
        reader.GetGuid(0), reader.GetString(1), reader.GetGuid(2),
        reader.GetFieldValue<string[]>(3), reader.GetFieldValue<string[]>(4));
}
