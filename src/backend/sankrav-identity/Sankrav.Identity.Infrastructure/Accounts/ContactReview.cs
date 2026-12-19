using Sankrav.Identity.Application.Accounts;
using Npgsql;

namespace Sankrav.Identity.Infrastructure.Accounts;

// Internal reconciliation only. An anonymous enrollment attempt must never quarantine a legitimate credential.
public sealed class ContactReview(NpgsqlDataSource database, ContactNormalizer normalizer, TimeProvider clock)
{
    public async Task<bool> QuarantineCollisionAsync(Guid left, Guid right, CancellationToken token)
    {
        const string read = """
            SELECT id,original,revision FROM account_contact
            WHERE id IN (@left,@right) AND state='verified' AND purpose='login' ORDER BY id
            """;
        var contacts = new List<(Guid Id, Destination? Address, long Revision)>();
        await using (var cmd = database.CreateCommand(read))
        {
            cmd.Parameters.AddWithValue("left", left);
            cmd.Parameters.AddWithValue("right", right);
            await using var reader = await cmd.ExecuteReaderAsync(token);
            while (await reader.ReadAsync(token))
            {
                contacts.Add((reader.GetGuid(0), normalizer.Parse(reader.GetString(1)), reader.GetInt64(2)));
            }
        }

        if (contacts.Count != 2 || contacts[0].Address is not { } key || key.Normalized != contacts[1].Address?.Normalized)
        {
            return false;
        }

        const string write = """
            WITH locked AS MATERIALIZED (
              SELECT actor,kind,normalized FROM account_contact WHERE state='verified' AND purpose='login' AND kind=@kind
                AND ((id=@first AND revision=@one) OR (id=@second AND revision=@two)) ORDER BY id FOR UPDATE
            ), collision AS (
              INSERT INTO account_quarantine(kind,normalized,owner_id,claimant,recorded)
              SELECT DISTINCT a.kind,v.key,a.actor,b.actor,@now FROM locked a JOIN locked b ON a.actor<b.actor
              CROSS JOIN LATERAL (VALUES (@value),(a.normalized),(b.normalized)) v(key)
              ON CONFLICT DO NOTHING RETURNING owner_id,claimant
            )
            INSERT INTO account_audit(actor,method,outcome,recorded)
            SELECT DISTINCT actor,'normalization','quarantined',@now FROM collision
            CROSS JOIN LATERAL (VALUES(owner_id),(claimant)) involved(actor)
            """;
        await using var update = database.CreateCommand(write);
        update.Parameters.AddWithValue("first", contacts[0].Id);
        update.Parameters.AddWithValue("second", contacts[1].Id);
        update.Parameters.AddWithValue("one", contacts[0].Revision);
        update.Parameters.AddWithValue("two", contacts[1].Revision);
        update.Parameters.AddWithValue("kind", key.Kind);
        update.Parameters.AddWithValue("value", key.Normalized);
        update.Parameters.AddWithValue("now", clock.GetUtcNow());
        var quarantined = await update.ExecuteNonQueryAsync(token) > 0;
        if (quarantined)
        {
            AccountRuntime.Record("normalization", "quarantined");
        }

        return quarantined;
    }
}
