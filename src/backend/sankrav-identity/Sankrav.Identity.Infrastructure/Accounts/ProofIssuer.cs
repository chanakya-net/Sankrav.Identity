using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Infrastructure.Accounts;

internal sealed record IssuePlan(Guid Id, Destination Address, Candidate? Candidate, string? Hash, DateTimeOffset Now);

internal sealed class ProofIssuer(
    UserManager<IdentityApplicationUser> manager,
    AccountSecrets secrets,
    IOptions<AccountOptions> options,
    IOptions<IdentityPlatformOptions> platform,
    AccountLimits limits,
    IPortalLocalizer? localizer = null)
{
    internal const string NewAccount = """
        WITH subject AS (
          INSERT INTO "AspNetUsers" ("Id","UserName","NormalizedUserName","EmailConfirmed","PhoneNumberConfirmed",
            "TwoFactorEnabled","LockoutEnabled","AccessFailedCount","SecurityStamp","ConcurrencyStamp",display_name,
            "Language",created_at_utc,"UpdatedAtUtc","PolicyAcceptedAtUtc")
          VALUES (@actor,@username,@username,false,false,false,true,0,@stamp,@stamp,@name,@language,@now,@now,@now)
          RETURNING "Id" AS actor,security_revision
        ),
        """;

    private const string Change = """
        WITH target AS (SELECT @actor AS actor),
        """ + AccountLimits.Counters + """
        , subject AS (
          SELECT u."Id" AS actor,security_revision FROM "AspNetUsers" u,gate
          WHERE u."Id"=@actor AND security_revision=@rev AND "Status"='active' AND allowed
            AND NOT EXISTS (SELECT FROM account_contact WHERE kind=@kind AND normalized=@value
              AND purpose='login' AND state='verified')
            AND NOT EXISTS (SELECT FROM account_quarantine WHERE kind=@kind AND normalized=@value)
          FOR UPDATE OF u
        ),
        """;

    internal const string InsertContact = """
        destination AS (
          INSERT INTO account_contact(id,actor,kind,original,normalized,notice,state)
          SELECT @contact,actor,@kind,@original,@value,@notice,'pending' FROM subject
        """;
    private const string NewContact = InsertContact + """
           ON CONFLICT (kind,normalized) WHERE state='pending' AND purpose='login'
          DO UPDATE SET notice=excluded.notice WHERE account_contact.actor=excluded.actor
          RETURNING id,actor
        ),
        """;

    private const string Existing = """
        WITH subject AS (
          SELECT "Id" AS actor,security_revision FROM "AspNetUsers"
          WHERE "Id"=@actor AND security_revision=@rev AND "Status"=@status
            AND ("Status"='active' OR NOT "ProtectedRecovery") FOR UPDATE
        ), destination AS (
          SELECT id,c.actor FROM account_contact c JOIN subject USING(actor)
          WHERE id=@contact AND c.state=@state AND c.purpose='login'
        ),
        """;

    private const string Write = """
        superseded AS (
          UPDATE account_challenge SET consumed=@now,pending_hash=NULL
          WHERE actor IN (SELECT actor FROM destination) AND purpose=@purpose AND consumed IS NULL RETURNING id,contact
        ), abandoned AS (
          UPDATE account_contact SET state='retired',revision=revision+1
          WHERE @purpose='Change' AND id IN (SELECT contact FROM superseded)
            AND id NOT IN (SELECT id FROM destination) AND state='pending'
        ), discarded AS (
          DELETE FROM account_delivery WHERE challenge IN (SELECT id FROM superseded)
        ), issued AS (
          INSERT INTO account_challenge(id,actor,contact,purpose,revision,digest,link_digest,code_until,expires,issued,pending_hash)
          SELECT @id,actor,d.id,@purpose,security_revision,@digest,@link,@codeUntil,@expires,@now,@hash
          FROM destination d JOIN subject USING(actor) CROSS JOIN (SELECT count(*) FROM superseded) prior
          RETURNING actor,id
        ), queued AS (
          INSERT INTO account_delivery(id,actor,challenge,sms,payload,due,expires)
          SELECT id,actor,id,@sms,@payload,@now,@expires FROM issued
        ), audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) SELECT actor,@purpose,'issued',@now FROM issued
        )
        SELECT EXISTS(SELECT FROM issued)
        """;

    private const string Guidance = """
        WITH audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded) VALUES (@actor,@purpose,'guidance',@now)
        )
        INSERT INTO account_delivery(id,actor,sms,payload,due,expires)
        VALUES (@id,@actor,@sms,@payload,@now,@expires) RETURNING true
        """;

    internal async Task<bool> IssueAsync(ProofRequest request, IssuePlan plan, CancellationToken token)
    {
        var current = plan.Candidate;
        var change = request.Purpose == ProofPurpose.Change;
        var actor = request.Recent?.Actor ?? current?.Actor ?? Guid.NewGuid();
        var guidance = request.Purpose == ProofPurpose.Enrollment && current?.State == "verified";
        var sql = change ? Change + NewContact + Write :
            guidance ? Guidance : (current is null ? NewAccount + InsertContact + " RETURNING id,actor)," : Existing) + Write;
        await using var cmd = limits.Database.CreateCommand(sql);
        var p = cmd.Parameters;
        if (change)
        {
            limits.Bind(cmd, plan.Address.Normalized, request.Origin, plan.Now, plan.Address.Kind);
        }
        else
        {
            p.AddWithValue("now", plan.Now);
        }

        var sms = plan.Address.Kind == "phone";
        var address = sms ? plan.Address.Normalized : plan.Address.Original;
        var locale = ResolveLocale(request, current);
        BindSubject(request, plan, actor, p);
        p.AddWithValue("kind", plan.Address.Kind);
        p.AddWithValue("original", plan.Address.Original);
        p.AddWithValue("value", plan.Address.Normalized);
        var noticeText = localizer?.RenderNotification(locale, NotificationTemplateKind.SecurityNotice)
            ?? "Your Sankrav sign-in details changed. Contact support if this was not you.";
        p.AddWithValue("notice", secrets.Seal(address, noticeText));
        p.AddWithValue("id", plan.Id);
        p.AddWithValue("purpose", request.Purpose.ToString());
        p.AddWithValue("sms", sms);
        p.AddWithValue("hash", NpgsqlDbType.Text, (object?)plan.Hash ?? DBNull.Value);
        var body = await PrepareMessageAsync(request, plan, address, locale, p);
        var guidanceText = localizer?.RenderNotification(locale, NotificationTemplateKind.ExistingAccountGuidance)
            ?? "Your Sankrav account already exists. Sign in or reset.";
        p.AddWithValue("payload", secrets.Seal(address, guidance ? guidanceText : body));
        return await cmd.ExecuteScalarAsync(token) is true;
    }

    private string ResolveLocale(ProofRequest request, Candidate? candidate)
    {
        var requested = request.Registration?.Language ?? candidate?.Language ?? request.Recent?.Language;
        if (!string.IsNullOrWhiteSpace(requested))
        {
            return localizer?.Negotiate(requested, null, null) ?? requested;
        }

        return localizer?.DefaultLocale ?? "en-IN";
    }

    private static void BindSubject(ProofRequest request, IssuePlan plan, Guid actor, NpgsqlParameterCollection p)
    {
        var current = plan.Candidate;
        p.AddWithValue("actor", actor);
        p.AddWithValue("rev", request.Recent?.Revision ?? current?.Revision ?? 1);
        p.AddWithValue("status", current?.Status ?? "pending");
        p.AddWithValue("state", current?.State ?? "pending");
        p.AddWithValue("username", actor.ToString("N"));
        p.AddWithValue("name", request.Registration?.Name ?? "");
        p.AddWithValue("language", request.Registration?.Language ?? "en-IN");
        p.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        p.AddWithValue("contact", current?.Contact ?? Guid.NewGuid());
    }

    private async Task<string> PrepareMessageAsync(
        ProofRequest request,
        IssuePlan plan,
        string address,
        string locale,
        NpgsqlParameterCollection p)
    {
        var purpose = request.Purpose;
        var bound = purpose == ProofPurpose.Enrollment && request.BrowserBinding != null;
        var config = options.Value;
        var codeUntil = plan.Now.AddSeconds(config.CodeSeconds);
        var expires = purpose switch
        {
            ProofPurpose.Enrollment when !bound => plan.Now.AddHours(config.LinkHours),
            ProofPurpose.Reset => plan.Now.AddMinutes(config.ResetMinutes),
            _ => codeUntil,
        };
        var scope = Proof.Scope(purpose, plan.Id, request.BrowserBinding);
        var code = plan.Address.Kind == "phone"
            ? await manager.GenerateUserTokenAsync(
                new IdentityApplicationUser
                {
                    PhoneNumber = address,
                    SecurityStamp = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
                },
                TokenOptions.DefaultPhoneProvider,
                scope)
            : RandomNumberGenerator.GetInt32(1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
        var link = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        p.AddWithValue("codeUntil", codeUntil);
        p.AddWithValue("expires", expires);
        p.AddWithValue("digest", secrets.Digest(scope, code));
        p.AddWithValue("link", NpgsqlDbType.Bytea, !bound && purpose is ProofPurpose.Enrollment or ProofPurpose.Reset
            ? secrets.Digest(scope, link) : DBNull.Value);
        if (bound)
        {
            // A cross-browser link cannot prove who supplied the password in the registration form.
            return localizer?.Format(locale, "mail.enrollment.code", code) ?? $"Sankrav verification code: {code}";
        }

        var origin = platform.Value.IssuerUri.TrimEnd('/');
        if (config.LinkPort is { } port)
        {
            origin = new UriBuilder(origin) { Port = port }.Uri.GetLeftPart(UriPartial.Authority);
        }

        var url = $"{origin}/Account/Verify#{purpose}.{plan.Id:N}.{link}";
        if (localizer is not null)
        {
            var kind = purpose switch
            {
                ProofPurpose.Enrollment => NotificationTemplateKind.EnrollmentEmail,
                ProofPurpose.Reset => NotificationTemplateKind.PasswordResetEmail,
                ProofPurpose.Phone => NotificationTemplateKind.PhoneOtpSms,
                _ => NotificationTemplateKind.ContactChangeCode,
            };
            return localizer.RenderNotification(locale, kind, code, url);
        }

        return purpose switch
        {
            ProofPurpose.Enrollment => $"Sankrav verification code: {code}\nOr confirm your registration at {url}",
            ProofPurpose.Reset => $"Reset your Sankrav password at {url}",
            _ => $"Sankrav {purpose} code: {code}",
        };
    }
}
