using System.Security.Cryptography;
using ErrorOr;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Infrastructure.Invitations;

public sealed record InvitationPageInfo(string ProductName, string MaskedEmail, bool RequiresMfa, string Email, Guid? Owner)
{
    public required string ReturnOrigin { get; init; }
    public required DateTimeOffset Expires { get; init; }
    public bool RegistrationComplete { get; init; }
    public override string ToString() => nameof(InvitationPageInfo);
}

public sealed class InvitationJourney(InvitationRepository repository, InvitationRegistration registration, TimeProvider clock)
{
    public async Task<InvitationPageInfo?> InspectAsync(string ticket, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        var row = await repository.FromTicketAsync(connection, ticket, clock.GetUtcNow(), ct);
        if (row == null || await repository.ClientAsync(row.Product, row.Client, ct) is not { } client)
        {
            return null;
        }
        var owner = await InvitationRepository.OwnerAsync(connection, row.Target, ct);
        if (row.Actor.HasValue && (row.Actor != owner?.Actor || row.Contact != owner?.Contact))
        {
            return null;
        }
        return new InvitationPageInfo(client.DisplayName, ContactMasker.MaskEmail(row.Target.Original), true,
            row.Target.Original, owner?.Actor)
        {
            ReturnOrigin = client.PrimaryOrigin()!,
            Expires = row.Expires,
            RegistrationComplete = row.Code == null && row.Actor != null
        };
    }

    public async Task<bool> ResendAsync(string ticket, RequestOrigin origin, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(origin);
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var now = clock.GetUtcNow();
        var row = await repository.FromTicketAsync(connection, ticket, now, ct);
        if (row?.Code == null || await repository.ClientAsync(row.Product, row.Client, ct) is not { } client)
        {
            return false;
        }
        var resolution = await repository.Limits.ResolveAsync(row.Target, origin, now, false, ct);
        if (!resolution.Allowed || !await repository.ReserveSendAsync(connection, row.Target, row.Id, now, ct))
        {
            return false;
        }
        await repository.QueueAsync(connection, row, client.DisplayName, now, ct);
        await tx.CommitAsync(ct);
        return true;
    }

    public async Task<ErrorOr<Authentication>> RegisterAsync(
        string ticket,
        string code,
        PreparedInvitationRegistration input,
        RequestOrigin origin,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(origin);
        try
        {
            await using var connection = await repository.Database.OpenConnectionAsync(ct);
            await using var tx = await connection.BeginTransactionAsync(ct);
            var now = clock.GetUtcNow();
            var row = await repository.FromTicketAsync(connection, ticket, now, ct);
            if (row?.Code == null || row.Attempts >= 5 || await repository.ClientAsync(row.Product, row.Client, ct) == null)
            {
                return Errors.Account.Restart;
            }
            var check = await repository.Limits.ResolveAsync(row.Target, origin, now, false, ct);
            if (!check.Allowed || check.Blocked)
            {
                return Errors.Account.Unavailable;
            }
            if (!MatchesCode(row, code))
            {
                await using var failed = connection.CreateCommand();
                failed.CommandText = "UPDATE identity_invitation SET attempts=attempts+1 WHERE id=@id";
                failed.Parameters.AddWithValue("id", row.Id);
                await failed.ExecuteNonQueryAsync(ct);
                await tx.CommitAsync(ct);
                return Errors.Account.Invalid;
            }
            if (row.Actor != null || check.Candidate?.State == "verified")
            {
                return Errors.Account.Review;
            }
            var result = await registration.RegisterAsync(connection, row.Target, input, now, ct);
            if (result.IsError)
            {
                return result;
            }
            var owner = await InvitationRepository.OwnerAsync(connection, row.Target, ct);
            if (owner?.Actor != result.Value.Actor)
            {
                return Errors.Account.Restart;
            }
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "UPDATE identity_invitation SET actor=@actor,contact=@contact,code_digest=NULL WHERE id=@id";
            cmd.Parameters.AddWithValue("id", row.Id);
            cmd.Parameters.AddWithValue("actor", owner.Value.Actor);
            cmd.Parameters.AddWithValue("contact", owner.Value.Contact);
            await cmd.ExecuteNonQueryAsync(ct);
            await tx.CommitAsync(ct);
            return result;
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return Errors.Account.Restart;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    private bool MatchesCode(InvitationRow row, string code) =>
        code is { Length: 8 } && code.All(char.IsAsciiDigit)
        && CryptographicOperations.FixedTimeEquals(row.Code!, repository.Secrets.Digest($"invite-code:{row.Id:N}:{row.Mail:N}", code));

    public async Task<string?> FinishAsync(string ticket, AuthenticatedCookieState session, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(session);
        await using var connection = await repository.Database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var now = clock.GetUtcNow();
        var row = await repository.FromTicketAsync(connection, ticket, now, ct);
        if (row == null || !AuthorizationInteractionPolicy.HasMfa(session.Amr) || session.AuthTimeUtc <= now.AddMinutes(-5)
            || session.AuthTimeUtc > now.AddSeconds(60) || await repository.ClientAsync(row.Product, row.Client, ct) is not { } client)
        {
            return null;
        }
        var owner = await InvitationRepository.OwnerAsync(connection, row.Target, ct);
        if (owner == null || owner.Value.Actor != session.AccountId || row.Actor != null &&
            (row.Actor != owner.Value.Actor || row.Contact != owner.Value.Contact))
        {
            return null;
        }
        var secret = InvitationRepository.RandomSecret();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            UPDATE identity_invitation SET actor=@actor,contact=@contact,code_digest=NULL,
                sid=@sid,security_revision=@rev,contact_version=@version,handoff_digest=@digest,handoff_until=@until
            WHERE id=@id
            """;
        cmd.Parameters.AddWithValue("id", row.Id);
        cmd.Parameters.AddWithValue("actor", session.AccountId);
        cmd.Parameters.AddWithValue("contact", owner.Value.Contact);
        cmd.Parameters.AddWithValue("version", owner.Value.Version);
        cmd.Parameters.AddWithValue("sid", session.SessionId);
        cmd.Parameters.AddWithValue("rev", session.SecurityRevision);
        cmd.Parameters.AddWithValue("digest", repository.Secrets.Digest($"invite-return:{row.Id:N}", secret));
        cmd.Parameters.AddWithValue("until", now.AddMinutes(3));
        await cmd.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
        return client.PrimaryOrigin() + "/join#" + new InvitationHandoff(row.Lookup, secret).Encode();
    }
}
