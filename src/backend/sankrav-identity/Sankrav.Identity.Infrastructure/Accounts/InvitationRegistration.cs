using System.Security.Cryptography;
using ErrorOr;
using FluentValidation;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Accounts.Validation;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Accounts;

public sealed class PreparedInvitationRegistration
{
    internal PreparedInvitationRegistration(Registration profile, string hash)
    {
        Profile = profile;
        Hash = hash;
    }

    internal Registration Profile { get; }
    internal string Hash { get; }
}

public sealed class InvitationRegistration(
    IValidator<InvitationSignup> validator,
    PasswordPolicy passwords,
    AccountSecrets secrets,
    IPortalLocalizer localizer,
    IOptions<SessionsEventsOptions> events)
{
    public async Task<ErrorOr<PreparedInvitationRegistration>> PrepareAsync(
        Registration registration,
        string password,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(registration);
        var check = await validator.ValidateAsync(new InvitationSignup(registration, password), ct);
        if (!check.IsValid)
        {
            return check.Errors[0].CustomState is Error error ? error : Errors.Account.Restart;
        }
        if (!localizer.IsSupported(registration.Language))
        {
            return Errors.Account.Restart;
        }
        var hash = await passwords.HashAsync(password, ct);
        return hash is null ? Errors.Account.Unavailable : new PreparedInvitationRegistration(registration, hash);
    }

    private const string LockOwner = """
        SELECT u."Id", c.id, c.state='pending' AND u."Status"='pending' AND NOT u."ProtectedRecovery"
          AND u."PasswordHash" IS NULL AND NOT u."TwoFactorEnabled"
          AND NOT EXISTS (SELECT FROM account_contact o WHERE o.actor=c.actor AND o.id<>c.id AND o.state<>'retired')
          AND NOT EXISTS (SELECT FROM identity_product_links l WHERE l.actor=c.actor)
        FROM account_contact c JOIN "AspNetUsers" u ON c.actor=u."Id"
        WHERE c.kind='email' AND c.normalized=@value AND c.purpose='login'
          AND (c.state IN ('pending','verified') OR u."Status" IN ('closed','disabled'))
        ORDER BY u."Id" FOR UPDATE OF u
        """;

    private const string Pending = """
        UPDATE "AspNetUsers" SET display_name=@name,"Language"=@language,"PolicyAcceptedAtUtc"=@now
        WHERE "Id"=@actor AND "Status"='pending' AND NOT "ProtectedRecovery" AND "PasswordHash" IS NULL
        """;

    // The invitation transaction has already verified and locked the challenge. Reuse the normal credential writer,
    // supplying only the password chosen with this proof. Its revision fence invalidates all earlier pending hashes.
    private const string Activate = """
        WITH accepted AS (
          SELECT c.actor,c.kind,c.id AS contact,@hash AS pending_hash
          FROM account_contact c JOIN "AspNetUsers" u ON c.actor=u."Id"
          WHERE c.id=@contact AND c.actor=@actor AND c.normalized=@value AND c.state='pending'
            AND c.kind='email' AND c.purpose='login' AND u."Status"='pending' AND NOT u."ProtectedRecovery"
            AND NOT EXISTS (SELECT FROM account_quarantine q WHERE q.kind=c.kind AND q.normalized=c.normalized)
        ),
        """ + CredentialWriter.Confirm + CredentialWriterFragments.Consequences + """
        , audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,'Enrollment','confirmed',@now FROM changed
        )
        SELECT revision FROM changed
        """ + EventOutboxSql.NotifyOutboxLateralJoin;

    internal async Task<ErrorOr<Authentication>> RegisterAsync(
        NpgsqlConnection connection,
        Destination destination,
        PreparedInvitationRegistration input,
        DateTimeOffset now,
        CancellationToken ct)
    {
        await using var find = connection.CreateCommand();
        find.CommandText = LockOwner;
        find.Parameters.AddWithValue("value", destination.Normalized);
        var actor = Guid.NewGuid();
        var contact = Guid.NewGuid();
        bool pending;
        await using (var reader = await find.ExecuteReaderAsync(ct))
        {
            pending = await reader.ReadAsync(ct);
            if (pending)
            {
                actor = reader.GetGuid(0);
                contact = reader.GetGuid(1);
                if (!reader.GetBoolean(2) || await reader.ReadAsync(ct))
                {
                    return Errors.Account.Review;
                }
            }
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = pending ? Pending
            : ProofIssuer.NewAccount + ProofIssuer.InsertContact + " RETURNING id) SELECT id FROM destination";
        var p = cmd.Parameters;
        p.AddWithValue("actor", actor);
        p.AddWithValue("contact", contact);
        p.AddWithValue("name", input.Profile.Name.Trim());
        p.AddWithValue("language", input.Profile.Language);
        p.AddWithValue("kind", "email");
        p.AddWithValue("original", destination.Original);
        p.AddWithValue("value", destination.Normalized);
        p.AddWithValue("username", actor.ToString("N"));
        var notice = localizer.RenderNotification(input.Profile.Language, NotificationTemplateKind.SecurityNotice);
        p.AddWithValue("notice", secrets.Seal(destination.Original, notice));
        p.AddWithValue("now", now);
        // Initial creation and verified activation must have distinct security stamps.
        p.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        await cmd.ExecuteNonQueryAsync(ct);
        p.RemoveAt("stamp");
        p.AddWithValue("purpose", nameof(ProofPurpose.Enrollment));
        p.AddWithValue("hash", input.Hash);
        CredentialWriter.BindChanges(
            p,
            new ChangeBinding(Guid.Empty, now, true, ["ContactVerified", "ProfileChanged", "SecurityRevisionChanged"]),
            events.Value.TombstoneRetention);
        cmd.CommandText = Activate;
        return await cmd.ExecuteScalarAsync(ct) is long revision
            ? new Authentication(actor, revision, "password", now)
            : Errors.Account.Restart;
    }
}
