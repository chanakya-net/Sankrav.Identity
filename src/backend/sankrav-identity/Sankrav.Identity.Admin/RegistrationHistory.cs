using System.Text.Json;
using Npgsql;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Admin;

internal static class RegistrationHistory
{
    internal static async Task<IResult> ListAsync(string clientId, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT h.revision,h.snapshot::text,h.recorded_at,r.active_revision
            FROM public.identity_registration_revisions h
            JOIN public.identity_client_registrations r ON r.client_id=h.client_id
            WHERE h.client_id=$1 AND ($2 OR r.product=ANY($3))
            ORDER BY h.revision DESC LIMIT 30
            """);
        cmd.Parameters.AddWithValue(clientId);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        while (await reader.ReadAsync(ct))
        {
            using var json = JsonDocument.Parse(reader.GetString(1));
            var registration = ReadCandidate(json.RootElement, actor.Name);
            items.Add(new
            {
                revision = reader.GetInt64(0),
                candidate = JsonSerializer.SerializeToElement(registration),
                recordedAt = reader.GetDateTime(2),
                activeRevision = reader.GetInt64(3),
            });
        }
        return Results.Ok(new { items });
    }

    // Stored snapshots are immutable and contain only non-secret registered metadata.
    private static ClientRegistrationSpec ReadCandidate(JsonElement json, string actor)
    {
        return new ClientRegistrationSpec(
            Text(json, "application_id"), Text(json, "client_id"), Text(json, "product"),
            Text(json, "platform"), Text(json, "environment"), Text(json, "client_type"),
            Text(json, "display_name"), Array(json, "redirect_uris"), Array(json, "logout_uris"),
            Optional(json, "backchannel_logout_uri"), Optional(json, "event_endpoint_uri"),
            Array(json, "scopes"), Array(json, "key_references"), Text(json, "owner"),
            true, actor, json.GetProperty("shared_device_default").GetBoolean());
    }

    private static string Text(JsonElement json, string field) => json.GetProperty(field).GetString() ?? string.Empty;
    private static string? Optional(JsonElement json, string field) => json.GetProperty(field).GetString();
    private static string[] Array(JsonElement json, string field) => json.GetProperty(field).EnumerateArray()
        .Select(item => item.GetString() ?? string.Empty).ToArray();
}
