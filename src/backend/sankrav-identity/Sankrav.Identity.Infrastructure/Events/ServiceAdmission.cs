using Npgsql;
using NpgsqlTypes;

namespace Sankrav.Identity.Infrastructure.Events;

// A cache hit only selects a key. Evaluate the effective binding again in the same read or write as the product operation.
public sealed class ServiceAdmission
{
    public string? Digest { get; set; }

    internal const string Status = """
        current_service AS MATERIALIZED (
            SELECT 1 WHERE @service_digest IS NULL OR (
                EXISTS (SELECT FROM identity_effective_credentials
                    WHERE name='identity--status-query--' || @product AND digest=@service_digest)
                AND EXISTS (SELECT FROM identity_client_registrations WHERE product=@product AND NOT disabled))
        )
        """;
    internal const string Signal = """
        current_service AS MATERIALIZED (
            SELECT 1 WHERE @service_digest IS NULL OR (
                EXISTS (SELECT FROM identity_effective_credentials
                    WHERE name='identity--product-signal--' || @product AND digest=@service_digest)
                AND EXISTS (SELECT FROM identity_client_registrations WHERE product=@product AND NOT disabled))
        )
        """;

    internal static void Bind(NpgsqlCommand cmd, ServiceAdmission? admission) =>
        cmd.Parameters.AddWithValue("service_digest", NpgsqlDbType.Text, (object?)admission?.Digest ?? DBNull.Value);
}
