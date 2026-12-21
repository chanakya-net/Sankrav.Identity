using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Invitations;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Portal;

namespace Sankrav.Identity.Infrastructure.Invitations;

internal sealed class ProductInvitationService(InvitationRepository repository, TimeProvider clock) : IProductInvitationService
{
    public async Task<InvitationStatus?> RegisterAsync(string product, string clientId, RegisterInvitation input, CancellationToken ct)
    {
        var target = repository.Email(input.Email);
        var client = await repository.ClientAsync(product, clientId, ct);
        if (client == null || target == null || input.ReturnKey != "join" || !input.Offer.IsValid())
        {
            return null;
        }
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var offer = input.Offer;
        await LockOfferAsync(connection, clientId, offer, ct);
        var now = clock.GetUtcNow();
        var expires = input.Expires.ToUniversalTime();
        if (expires <= now)
        {
            return null;
        }
        var prior = await repository.FindAsync(connection, product, clientId, offer, ct);
        if (prior != null)
        {
            return prior.Target.Normalized == target.Normalized
                && prior.Expires.ToUnixTimeMilliseconds() == expires.ToUnixTimeMilliseconds()
                ? prior.Status : null;
        }
        // An identical retry retains its original terms even after an operator lowers the cap.
        if (expires > now.AddDays(client.InvitationDays).AddSeconds(60))
        {
            return null;
        }
        await using var cancelled = connection.CreateCommand();
        cancelled.CommandText = """
            SELECT EXISTS(SELECT FROM identity_invitation_cancellation
                WHERE product=@product AND client=@client AND workspace=@workspace AND offer=@offer AND version=@version)
            """;
        InvitationRepository.Bind(cancelled, product, clientId, offer);
        if (await cancelled.ExecuteScalarAsync(ct) is true)
        {
            return new InvitationStatus(offer, offer.InvitationId, "Cancelled");
        }
        var resolution = await repository.Limits.ResolveAsync(target, new RequestOrigin(clientId, product), now, false, ct);
        if (!resolution.Allowed)
        {
            throw new InvitationThrottledException();
        }
        var row = new InvitationRow
        {
            Lookup = new InvitationLookup(offer, Guid.NewGuid()),
            Product = product,
            Client = clientId,
            Target = target,
            Expires = expires,
            Delivery = "Queued",
            Mail = Guid.Empty,
            Actor = resolution.Candidate?.State == "verified" ? resolution.Candidate.Actor : null,
            Contact = resolution.Candidate?.State == "verified" ? resolution.Candidate.Contact : null
        };
        if (!await repository.ReserveSendAsync(connection, target, row.Id, now, ct))
        {
            throw new InvitationThrottledException();
        }
        await InsertAsync(connection, row, ct);
        await repository.QueueAsync(connection, row, client.DisplayName, now, ct);
        await tx.CommitAsync(ct);
        return row.Status;
    }

    private static async Task LockOfferAsync(
        NpgsqlConnection connection,
        string clientId,
        InvitationReference offer,
        CancellationToken ct)
    {
        await using var guard = connection.CreateCommand();
        guard.CommandText = "SELECT pg_advisory_xact_lock(hashtextextended(@key, 42))";
        guard.Parameters.AddWithValue("key", $"{clientId}/{offer.Workspace}/{offer.InvitationId:D}");
        await guard.ExecuteNonQueryAsync(ct);
    }

    private async Task InsertAsync(NpgsqlConnection connection, InvitationRow row, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO identity_invitation(id,product,client,workspace,offer,version,address,address_key,expires,mail_id,actor,contact)
            VALUES (@id,@product,@client,@workspace,@offer,@version,@address,@key,@expires,@id,@actor,@contact)
            """;
        InvitationRepository.Bind(cmd, row.Product, row.Client, row.Lookup.Offer);
        cmd.Parameters.AddWithValue("id", row.Id);
        cmd.Parameters.AddWithValue("address", repository.Secrets.Seal(row.Target.Original, row.Target.Normalized));
        cmd.Parameters.AddWithValue("key", repository.Secrets.Digest("invite-target", row.Target.Normalized));
        cmd.Parameters.AddWithValue("expires", row.Expires);
        cmd.Parameters.AddWithValue("actor", NpgsqlDbType.Uuid, (object?)row.Actor ?? DBNull.Value);
        cmd.Parameters.AddWithValue("contact", NpgsqlDbType.Uuid, (object?)row.Contact ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<InvitationStatus?> StatusAsync(string product, string clientId, InvitationLookup input, CancellationToken ct)
    {
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        var row = await repository.FindAsync(connection, product, clientId, input.Offer, ct);
        return row?.Id == input.ChallengeId ? row.Status : null;
    }

    public async Task<InvitationStatus?> CancelAsync(string product, string clientId, InvitationLookup input, CancellationToken ct)
    {
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var row = await repository.FindAsync(connection, product, clientId, input.Offer, ct);
        if (row?.Id != input.ChallengeId)
        {
            return null;
        }
        await CancelKnownAsync(connection, row, ct);
        await tx.CommitAsync(ct);
        return row.Status with { Delivery = "Cancelled" };
    }

    public async Task<InvitationStatus?> CancelOfferAsync(
        string product,
        string clientId,
        InvitationReference offer,
        CancellationToken ct)
    {
        var client = await repository.ClientAsync(product, clientId, ct);
        if (client == null)
        {
            return null;
        }
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        await LockOfferAsync(connection, clientId, offer, ct);
        var row = await repository.FindAsync(connection, product, clientId, offer, ct);
        if (row != null)
        {
            await CancelKnownAsync(connection, row, ct);
        }
        // The registration response may have been lost, or a delayed request may not have arrived yet.
        // Retain a scoped denial beyond the maximum offer lifetime and allowed clock drift.
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO identity_invitation_cancellation(product,client,workspace,offer,version,expires)
            VALUES (@product,@client,@workspace,@offer,@version,@expires)
            ON CONFLICT (product,client,workspace,offer,version) DO UPDATE
              SET expires=greatest(identity_invitation_cancellation.expires,excluded.expires)
            """;
        InvitationRepository.Bind(cmd, product, clientId, offer);
        // For an unseen offer there is no original expiry to compare. A later cap increase
        // must not admit a delayed request after the current shorter window has elapsed.
        var now = clock.GetUtcNow();
        var until = row == null
            ? now.AddDays(Sankrav.Identity.Domain.Entities.ClientRegistration.MaxInvitationDays)
            : MaxExpiry(now.AddDays(client.InvitationDays), row.Expires);
        cmd.Parameters.AddWithValue("expires", until.AddHours(1));
        await cmd.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
        return new InvitationStatus(offer, row?.Id ?? offer.InvitationId, "Cancelled");
    }

    private static DateTimeOffset MaxExpiry(DateTimeOffset limit, DateTimeOffset expiry) => limit < expiry ? expiry : limit;

    private static async Task CancelKnownAsync(NpgsqlConnection connection, InvitationRow row, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            UPDATE identity_invitation SET cancelled=true,link_digest=NULL,code_digest=NULL,handoff_digest=NULL,sid=NULL WHERE id=@id;
            DELETE FROM account_delivery WHERE id=@mail;
            """;
        cmd.Parameters.AddWithValue("id", row.Id);
        cmd.Parameters.AddWithValue("mail", row.Mail);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<InvitationEvidence?> ResolveAsync(string product, string clientId, ResolveInvitation input, CancellationToken ct)
    {
        if (!input.Handoff.IsValid() || !Guid.TryParseExact(input.Subject, "D", out var subject)
            || await repository.ClientAsync(product, clientId, ct) == null)
        {
            return null;
        }
        var lookup = input.Handoff.Invitation;
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var row = await repository.FindAsync(connection, product, clientId, lookup.Offer, ct);
        if (row == null || row.Id != lookup.ChallengeId || row.Actor != subject || row.Delivery == "Cancelled")
        {
            return null;
        }
        var owner = await InvitationRepository.OwnerAsync(connection, row.Target, ct);
        if (owner == null || owner.Value.Actor != subject || owner.Value.Contact != row.Contact)
        {
            return null;
        }
        var now = clock.GetUtcNow();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = ConsumeHandoff;
        cmd.Parameters.AddWithValue("id", row.Id);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("revision", input.SecurityRevision);
        cmd.Parameters.AddWithValue("sid", input.Sid);
        cmd.Parameters.AddWithValue("contact", owner.Value.Version);
        cmd.Parameters.AddWithValue("digest", repository.Secrets.Digest($"invite-return:{row.Id:N}", input.Handoff.Token));
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return null;
        }
        await tx.CommitAsync(ct);
        return new InvitationEvidence(lookup, repository.Issuer, input.Subject, input.Sid, input.SecurityRevision,
            owner.Value.Version, row.Expires < now.AddMinutes(1) ? row.Expires : now.AddMinutes(1));
    }

    private const string ConsumeHandoff = $"""
        UPDATE identity_invitation i SET handoff_digest=NULL, handoff_until=NULL, sid=NULL, code_digest=NULL
        FROM identity_session_client_bindings b JOIN identity_provider_sessions ps ON ps.session_id=b.session_id AND ps.actor=b.subject
        JOIN "AspNetUsers" u ON u."Id"=ps.actor
        WHERE i.id=@id AND i.expires>@now AND NOT i.cancelled AND i.handoff_digest=@digest AND i.handoff_until>@now
          AND i.actor=b.subject AND b.client_id=i.client AND b.product=i.product AND i.sid=@sid AND b.session_id=@sid
          AND i.security_revision=@revision AND ps.security_revision=@revision AND b.security_revision=@revision
          AND u.security_revision=@revision AND u.contact_version=@contact AND i.contact_version=@contact AND u."Status"='active'
          AND b.revoked_at_utc IS NULL AND ps.revoked_at_utc IS NULL AND ps.auth_time_utc>@now-interval '5 minutes'
          AND ps.idle_expires_at_utc>@now AND ps.absolute_expires_at_utc>@now AND ({SessionLifetimePolicySql.Expiry})>@now
          AND 'mfa'=ANY(ps.amr) AND ('totp'=ANY(ps.amr) OR 'recovery'=ANY(ps.amr))
          AND NOT EXISTS (SELECT FROM identity_product_links l WHERE l.product=i.product AND l.actor=i.actor AND l.state='disconnected')
        """;
}
