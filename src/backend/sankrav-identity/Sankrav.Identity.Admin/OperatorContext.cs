using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed class OperatorContext
{
    internal string Name { get; private set; } = string.Empty;
    internal string[] Grants { get; private set; } = [];
    internal string[] ProductScopes { get; private set; } = [];
    internal Guid Id { get; private set; }
    internal Guid Version { get; private set; }
    internal Guid SessionId { get; private set; }
    internal bool Global => ProductScopes.Contains("*", StringComparer.Ordinal);

    internal bool CanAccessProduct(string product) => Global || ProductScopes.Contains(product, StringComparer.Ordinal);

    internal void Attach(HttpContext context, OperatorAccount account, Guid session)
    {
        Name = account.Name;
        Id = account.Id;
        Version = account.Version;
        Grants = account.Grants;
        ProductScopes = account.ProductScopes;
        SessionId = session;
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, Name), new Claim(ClaimTypes.NameIdentifier, session.ToString("N"))], "SankravOperator"));
    }

    internal async Task<bool> LockGrantAsync(NpgsqlConnection connection, string grant, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM admin.operator_account
            WHERE id=$1 AND version=$2 AND state='active' AND ($3='session' OR $3=ANY(grants)) FOR SHARE
            """;
        cmd.Parameters.AddWithValue(Id);
        cmd.Parameters.AddWithValue(Version);
        cmd.Parameters.AddWithValue(grant);
        if (await cmd.ExecuteScalarAsync(ct) is null)
        {
            return false;
        }
        cmd.Parameters.Clear();
        cmd.CommandText = """
            SELECT 1 FROM admin.session WHERE id=$1 AND operator_id=$2 AND version=$3
                AND revoked IS NULL AND last_seen>clock_timestamp()-interval '15 minutes' AND created>clock_timestamp()-interval '4 hours'
            FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(SessionId);
        cmd.Parameters.AddWithValue(Id);
        cmd.Parameters.AddWithValue(Version);
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }

    internal async Task<bool> LockProofAsync(
        NpgsqlConnection connection, string grant, Guid operationId, string intent, CancellationToken ct)
    {
        if (!await LockGrantAsync(connection, grant, ct))
        {
            return false;
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            UPDATE admin.operator_proof SET consumed=now()
            WHERE session_id=$1 AND operation_id=$2 AND grant_name=$3
                AND intent_hash=$4 AND expires>clock_timestamp() AND consumed IS NULL
            """;
        cmd.Parameters.AddWithValue(SessionId);
        cmd.Parameters.AddWithValue(operationId);
        cmd.Parameters.AddWithValue(grant);
        cmd.Parameters.AddWithValue(IntentHash(intent));
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    internal static string CommandIntent(params string?[] fields) => Convert.ToHexString(IntentHash(
        string.Concat(fields.Select(field => field is null
            ? "-:"
            : field.Length.ToString(CultureInfo.InvariantCulture) + ":" + field))));

    internal static byte[] IntentHash(string intent) => SHA256.HashData(Encoding.UTF8.GetBytes(intent));

    internal static bool ValidReason(string? reason) => reason?.Trim() is { Length: >= 4 and <= 120 }
        && !reason.Any(char.IsControl) && !reason.Contains('@') && !reason.Contains("://", StringComparison.Ordinal);
}

internal sealed record Grant(string Permission, bool ProductScoped);

internal static class GrantExtensions
{
    internal static RouteHandlerBuilder RequireGrant(this RouteHandlerBuilder builder, string permission, bool productScoped = false) =>
        builder.WithMetadata(new Grant(permission, productScoped));
}

internal sealed record Login(string Name, string Password, string Code)
{
    public override string ToString() => nameof(Login);
}
