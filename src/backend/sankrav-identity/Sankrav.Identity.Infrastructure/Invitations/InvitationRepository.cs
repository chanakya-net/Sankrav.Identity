using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Infrastructure.Invitations;

internal sealed class InvitationRow
{
    internal required InvitationLookup Lookup { get; init; }
    internal required string Product { get; init; }
    internal required string Client { get; init; }
    internal required Destination Target { get; init; }
    internal required DateTimeOffset Expires { get; init; }
    internal required Guid Mail { get; init; }
    internal byte[]? Code { get; init; }
    internal Guid? Actor { get; init; }
    internal Guid? Contact { get; init; }
    internal required string Delivery { get; init; }
    internal int Attempts { get; init; }
    internal Guid Id => Lookup.ChallengeId;
    internal InvitationStatus Status => new(Lookup.Offer, Id, Delivery, ContactMasker.MaskEmail(Target.Original));
}

public sealed class InvitationRepository(
    NpgsqlDataSource database,
    AccountSecrets secrets,
    IOptions<AccountOptions> accounts,
    IOptions<IdentityPlatformOptions> platform,
    IClientRegistryReader registry,
    ContactNormalizer normalizer)
{
    internal NpgsqlDataSource Database => database;
    internal AccountLimits Limits { get; } = new(database, secrets, accounts);
    internal AccountSecrets Secrets => secrets;
    internal string Issuer => platform.Value.IssuerUri.TrimEnd('/');

    internal Destination? Email(string email) => normalizer.Parse(email) is { Kind: "email" } target ? target : null;

    internal async Task<ClientRegistration?> ClientAsync(string product, string client, CancellationToken ct)
    {
        var admission = await registry.FindForAdmissionAsync(client, ct);
        if (admission is not { Invitations: true, EmergencyStop: false, Registration: { Disabled: false, IsConfidential: true } current }
            || current.Product != product || current.ClientId != client)
        {
            return null;
        }
        var origin = current.PrimaryOrigin();
        return origin != null && origin.StartsWith("https://", StringComparison.Ordinal)
            && current.RedirectUris.All(uri => uri.StartsWith(origin + "/", StringComparison.Ordinal)) ? current : null;
    }

    internal async Task<bool> ReserveSendAsync(
        NpgsqlConnection connection,
        Destination target,
        Guid challenge,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var key = Convert.ToHexString(secrets.Digest("invite-recipient", target.Normalized));
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO account_limit(bucket,until_at,hits) VALUES (@recipient,@hour,1),(@challenge,@next,1)
            ON CONFLICT(bucket) DO UPDATE SET
              hits=CASE WHEN account_limit.until_at<=@now THEN 1 ELSE account_limit.hits+1 END,
              until_at=CASE WHEN account_limit.until_at<=@now THEN excluded.until_at ELSE account_limit.until_at END
            RETURNING bucket,hits
            """;
        var recipient = "invite-recipient:" + key;
        cmd.Parameters.AddWithValue("recipient", recipient);
        cmd.Parameters.AddWithValue("challenge", "invite-send:" + challenge.ToString("N"));
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("hour", now.AddHours(1));
        cmd.Parameters.AddWithValue("next", now.AddSeconds(accounts.Value.CooldownSeconds));
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            if (reader.GetInt32(1) > (reader.GetString(0) == recipient ? accounts.Value.HourlySends : 1))
            {
                return false;
            }
        }
        return true;
    }

    internal static string RandomSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    internal static void Bind(NpgsqlCommand cmd, string product, string client, InvitationReference offer)
    {
        cmd.Parameters.AddWithValue("product", product);
        cmd.Parameters.AddWithValue("client", client);
        cmd.Parameters.AddWithValue("workspace", offer.Workspace);
        cmd.Parameters.AddWithValue("offer", offer.InvitationId);
        cmd.Parameters.AddWithValue("version", offer.Version);
    }

    private const string SelectRow = """
        SELECT i.id,i.product,i.client,i.workspace,i.offer,i.version,i.address,i.expires,i.actor,i.contact,
          i.code_digest,i.attempts,i.mail_id,CASE WHEN i.cancelled THEN 'Cancelled' ELSE m.outcome END AS delivery
        FROM identity_invitation i JOIN identity_invitation_mail m ON i.mail_id=m.id
        """;

    internal async Task<InvitationRow?> FindAsync(
        NpgsqlConnection connection,
        string product,
        string client,
        InvitationReference offer,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = SelectRow + """
             WHERE i.client=@client AND i.product=@product AND i.workspace=@workspace
               AND i.offer=@offer AND i.version=@version FOR UPDATE OF i
            """;
        Bind(cmd, product, client, offer);
        return await ReadAsync(cmd, ct);
    }

    internal async Task<InvitationRow?> FromTicketAsync(
        NpgsqlConnection connection,
        string ticket,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (ticket is not { Length: 80 } || ticket[36] != '.' || !Guid.TryParseExact(ticket.AsSpan(0, 36), "D", out var id))
        {
            return null;
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = SelectRow + """
             WHERE i.id=@id AND i.link_digest=@digest AND NOT i.cancelled AND i.expires>@now FOR UPDATE OF i
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("digest", secrets.Digest($"invite-link:{id:N}", ticket[37..]));
        cmd.Parameters.AddWithValue("now", now);
        return await ReadAsync(cmd, ct);
    }

    private async Task<InvitationRow?> ReadAsync(NpgsqlCommand cmd, CancellationToken ct)
    {
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }
        var address = secrets.Open(reader.GetFieldValue<byte[]>(6));
        var offer = new InvitationReference(reader.GetGuid(4), reader.GetInt64(5), reader.GetString(3));
        return new InvitationRow
        {
            Lookup = new InvitationLookup(offer, reader.GetGuid(0)),
            Product = reader.GetString(1),
            Client = reader.GetString(2),
            Target = new Destination("email", address.Recipient, address.Body),
            Expires = reader.GetFieldValue<DateTimeOffset>(7),
            Actor = reader.IsDBNull(8) ? null : reader.GetGuid(8),
            Contact = reader.IsDBNull(9) ? null : reader.GetGuid(9),
            Code = reader.IsDBNull(10) ? null : reader.GetFieldValue<byte[]>(10),
            Attempts = reader.GetInt32(11),
            Mail = reader.GetGuid(12),
            Delivery = reader.GetString(13)
        };
    }

    internal async Task QueueAsync(
        NpgsqlConnection connection,
        InvitationRow row,
        string name,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var link = RandomSecret();
        var code = RandomNumberGenerator.GetInt32(100_000_000).ToString("D8", CultureInfo.InvariantCulture);
        var mail = Guid.NewGuid();
        var body = $"""
            You have been invited to {name}.

            Open this private link to join:
            {Issuer}/Account/Invitation#{row.Id:D}.{link}

            Invitation code: {code}

            New to Sankrav? Enter this code once on the create account form to verify this email.
            Already have a Sankrav Account? Use your usual sign-in for this address.
            Your authenticator app provides a separate code if needed.

            This invitation expires at {row.Expires.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)}.
            Do not forward this message. Ignore it if you did not expect an invitation.
            """;
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            DELETE FROM account_delivery WHERE id=@old;
            INSERT INTO identity_invitation_mail(id,outcome,expires) VALUES(@mail,'Queued',@expires);
            UPDATE identity_invitation SET mail_id=@mail,link_digest=@link,code_digest=@code,attempts=0,
                handoff_digest=NULL,handoff_until=NULL,sid=NULL WHERE id=@id;
            INSERT INTO account_delivery(id,actor,sms,payload,due,expires) VALUES(@mail,@id,false,@payload,@now,@expires);
            """;
        cmd.Parameters.AddWithValue("id", row.Id);
        cmd.Parameters.AddWithValue("old", row.Mail);
        cmd.Parameters.AddWithValue("mail", mail);
        cmd.Parameters.AddWithValue("link", secrets.Digest($"invite-link:{row.Id:N}", link));
        cmd.Parameters.AddWithValue("code", secrets.Digest($"invite-code:{row.Id:N}:{mail:N}", code));
        cmd.Parameters.AddWithValue("payload", secrets.Seal(row.Target.Original, body));
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("expires", row.Expires);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    internal static async Task<(Guid Actor, Guid Contact, long Version)?> OwnerAsync(
        NpgsqlConnection connection,
        Destination target,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT c.actor,c.id,u.contact_version FROM account_contact c JOIN "AspNetUsers" u ON u."Id"=c.actor
            WHERE c.kind='email' AND c.normalized=@email AND c.state='verified' AND c.purpose='login'
              AND u."Status"='active' AND NOT EXISTS (
                SELECT FROM account_quarantine q WHERE q.kind='email' AND q.normalized=@email)
            FOR SHARE OF u,c
            """;
        cmd.Parameters.AddWithValue("email", target.Normalized);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? (reader.GetGuid(0), reader.GetGuid(1), reader.GetInt64(2)) : null;
    }
}
