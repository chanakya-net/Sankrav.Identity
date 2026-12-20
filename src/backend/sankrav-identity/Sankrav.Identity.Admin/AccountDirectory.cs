using Npgsql;
using Sankrav.Identity.Infrastructure.Portal;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Admin;

internal sealed record UserQuery(string Query, string State, string? Cursor = null);
internal sealed record Contact(Guid Id, string Kind, string Masked, bool Verified);
internal sealed record DirectoryAccount(
    Guid Id, string Name, string Contact, string State, string[] Products, int Sessions, long Revision, List<Contact> Contacts);

internal sealed class AccountDirectory(NpgsqlDataSource database, OperatorContext actor)
{
    private const string State = """
        CASE WHEN u."Status"='active' AND (u."LockoutEnd">now() OR u.mfa_lockout_end_utc>now())
             THEN 'locked' ELSE u."Status" END
        """;
    private const string Filter = """
        FROM public."AspNetUsers" u
        WHERE (@global OR (
          EXISTS (SELECT 1 FROM identity_product_links l WHERE l.actor=u."Id" AND l.state='active' AND l.product=ANY(@scope))
          AND NOT EXISTS (SELECT 1 FROM identity_product_links l
            WHERE l.actor=u."Id" AND l.state='active' AND NOT (l.product=ANY(@scope)))
          AND NOT EXISTS (SELECT 1 FROM identity_session_client_bindings b
            WHERE b.subject=u."Id" AND NOT (b.product=ANY(@scope)))))
          AND (@query='' OR strpos(lower(u.display_name),lower(@query))>0 OR starts_with(u."Id"::text,lower(@query)))
        """;
    private const string Fields = $"""
        SELECT u."Id",coalesce(nullif(u.display_name,''),'Unnamed account'),u.security_revision,
            u."Email",u."PhoneNumber",
            ARRAY(SELECT l.product FROM identity_product_links l WHERE l.actor=u."Id" AND l.state='active' ORDER BY l.product),
            (SELECT count(*)::int FROM identity_provider_sessions ps WHERE ps.actor=u."Id" AND ps.revoked_at_utc IS NULL
              AND ps.security_revision=u.security_revision AND ps.idle_expires_at_utc>now() AND ps.absolute_expires_at_utc>now()
              AND ({SessionLifetimePolicySql.Expiry})>now()),
        """ + State;
    private const string Contacts = """
        SELECT actor,id,kind,original,state='verified' FROM account_contact
        WHERE actor=ANY(@accounts) AND state IN ('pending','verified') ORDER BY state DESC,kind,id
        """;
    private const string Search = "SELECT " + State + " AS state,count(*) " + Filter + " GROUP BY 1; " +
        Fields + " " + Filter + " AND (@state='all' OR (" + State + ")=@state) " +
        "AND u.\"Id\">@cursor ORDER BY u.\"Id\" LIMIT 26";
    private static readonly string[] States = ["all", "active", "disabled", "pending", "closed", "locked"];

    internal static void Map(RouteGroupBuilder api) =>
        api.MapPost("/users/search", (UserQuery query, AccountDirectory accounts, CancellationToken ct) =>
            accounts.SearchAsync(query, ct)).RequireGrant("users.read");

    private async Task<IResult> SearchAsync(UserQuery input, CancellationToken ct)
    {
        var cursor = Guid.Empty;
        if (input.Query is not { Length: <= 100 } || !States.Contains(input.State)
            || (input.Cursor is not null && !Guid.TryParseExact(input.Cursor, "D", out cursor)))
        {
            return Results.BadRequest();
        }
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = Search;
        cmd.Parameters.AddWithValue("query", input.Query.Trim());
        cmd.Parameters.AddWithValue("state", input.State);
        cmd.Parameters.AddWithValue("cursor", cursor);
        cmd.Parameters.AddWithValue("global", actor.Global);
        cmd.Parameters.AddWithValue("scope", actor.ProductScopes);
        var counts = States.ToDictionary(state => state, _ => 0L, StringComparer.Ordinal);
        var items = new List<DirectoryAccount>();
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                var count = reader.GetInt64(1);
                counts[reader.GetString(0)] = count;
                counts["all"] += count;
            }
            await reader.NextResultAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                items.Add(Read(reader));
            }
        }
        var next = items.Count > 25 ? items[24].Id.ToString("D") : null;
        if (next is not null)
        {
            items.RemoveAt(25);
        }
        await AddContactsAsync(connection, items, ct);
        await OperatorAudit.WriteAsync(connection, actor.Name, "users.search", $"Filter {input.State}, returned {items.Count}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { items, counts, next });
    }

    internal static async Task<DirectoryAccount> GetAsync(NpgsqlConnection connection, Guid id, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = Fields + " FROM public.\"AspNetUsers\" u WHERE u.\"Id\"=$1";
        cmd.Parameters.AddWithValue(id);
        DirectoryAccount item;
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            await reader.ReadAsync(ct);
            item = Read(reader);
        }
        await AddContactsAsync(connection, [item], ct);
        return item;
    }

    private static DirectoryAccount Read(NpgsqlDataReader reader)
    {
        var contact = !reader.IsDBNull(3)
            ? ContactMasker.Mask("email", reader.GetString(3))
            : reader.IsDBNull(4) ? string.Empty : ContactMasker.Mask("phone", reader.GetString(4));
        return new DirectoryAccount(
            reader.GetGuid(0), reader.GetString(1), contact, reader.GetString(7),
            reader.GetFieldValue<string[]>(5), reader.GetInt32(6), reader.GetInt64(2), []);
    }

    private static async Task AddContactsAsync(NpgsqlConnection connection, List<DirectoryAccount> items, CancellationToken ct)
    {
        if (items.Count == 0)
        {
            return;
        }
        var accounts = items.ToDictionary(item => item.Id);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = Contacts;
        cmd.Parameters.AddWithValue("accounts", accounts.Keys.ToArray());
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var account = accounts[reader.GetGuid(0)];
            var kind = reader.GetString(2);
            account.Contacts.Add(new Contact(reader.GetGuid(1), kind, ContactMasker.Mask(kind, reader.GetString(3)), reader.GetBoolean(4)));
        }
        for (var i = 0; i < items.Count; i++)
        {
            if (items[i].Contacts.Count > 0)
            {
                items[i] = items[i] with { Contact = items[i].Contacts[0].Masked };
            }
        }
    }
}
