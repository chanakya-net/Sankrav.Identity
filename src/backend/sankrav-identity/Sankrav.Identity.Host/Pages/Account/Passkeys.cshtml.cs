using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Infrastructure.Portal;
using Sankrav.Identity.Infrastructure.Invitations;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed class PasskeysModel(
    IAccountOperations accounts,
    IOptions<AccountOptions> config,
    IPasskeyHandler<IdentityApplicationUser> validator,
    NpgsqlDataSource database,
    IConfiguration settings,
    IClientRegistryReader registry) : AccountPage(accounts, config.Value)
{
    private const string Ticket = "__Host-sankrav-webauthn";
    private const string Live = $"""
        SELECT 1 FROM "AspNetUsers" u JOIN identity_provider_sessions ps ON ps.actor=u."Id"
        WHERE u."Id"=@actor AND ps.session_id=@sid AND u."Status"='active' AND ps.revoked_at_utc IS NULL
          AND least(ps.idle_expires_at_utc,ps.absolute_expires_at_utc,({SessionLifetimePolicySql.Expiry}))>clock_timestamp()
          AND u.security_revision=@revision AND ps.security_revision=u.security_revision
          AND (u."PasswordHash" IS NOT NULL OR EXISTS (
            SELECT FROM account_contact WHERE actor=u."Id" AND state='verified' AND purpose='login' AND kind='phone'))
          AND EXISTS(SELECT FROM identity_feature_switches WHERE name='passkeys' AND enabled)
        FOR UPDATE OF u,ps
        """;

    public List<(Guid Id, string Label)> Credentials { get; } = [];
    public bool CanEnroll => settings.GetValue<bool>("PasskeyPilot:Enroll");
    public bool Login { get; private set; }
    private string Rp => HttpContext.RequestServices.GetRequiredService<IOptions<IdentityPasskeyOptions>>().Value.ServerDomain!;
    private CancellationToken Aborted => HttpContext.RequestAborted;

    public Guid? InvitationCorrelation { get; private set; }

    internal static Task<bool> LoginAvailableAsync(HttpContext http) => AvailableAsync(http, true);

    private static async Task<bool> AvailableAsync(HttpContext http, bool login)
    {
        var services = http.RequestServices;
        var config = services.GetRequiredService<IConfiguration>();
        if (!config.GetValue<bool>("PasskeyPilot:Visible") || (login && !config.GetValue<bool>("PasskeyPilot:Authenticate"))
            || !http.Request.IsHttps)
        {
            return false;
        }
        var domain = services.GetRequiredService<IOptions<IdentityPasskeyOptions>>().Value.ServerDomain;
        if (!string.Equals(http.Request.Host.Host, domain, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        var db = services.GetRequiredService<NpgsqlDataSource>();
        await using var cmd = db.CreateCommand("SELECT enabled FROM identity_feature_switches WHERE name='passkeys'");
        return await cmd.ExecuteScalarAsync(http.RequestAborted) is true;
    }

    public async Task<IActionResult> OnGetAsync(bool login = false)
    {
        if (!await AvailableAsync(HttpContext, login))
        {
            return NotFound();
        }
        Login = login;
        if (login && ReturnUrl == InvitationModel.PagePath)
        {
            var now = HttpContext.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
            var interaction = InvitationInteraction.Read(HttpContext, now);
            if (interaction is not { Key: null } || ValidatedSession != null)
            {
                return RedirectToPage(InvitationModel.PagePath);
            }
            InvitationCorrelation = interaction.Correlation;
        }
        if (login)
        {
            return Page();
        }
        if (ValidatedSession is not { } active)
        {
            return RedirectToPage("/Account/SignIn");
        }
        if (RequireFreshProofOrRedirect(SensitiveOperation.RemoveSignInMethod, "/Account/Passkeys", "passkeys") is { } step)
        {
            return step;
        }
        await using var cmd = database.CreateCommand("""
            SELECT id,label FROM identity_passkey WHERE actor=$1 AND rp=$2 AND revoked IS NULL ORDER BY created DESC LIMIT 10
            """);
        cmd.Parameters.AddWithValue(active.AccountId);
        cmd.Parameters.AddWithValue(Rp);
        await using var reader = await cmd.ExecuteReaderAsync(Aborted);
        while (await reader.ReadAsync(Aborted))
        {
            Credentials.Add((reader.GetGuid(0), reader.GetString(1)));
        }
        return Page();
    }

    public async Task<IActionResult> OnPostOptionsAsync([FromForm] bool login)
    {
        if (!await AvailableAsync(HttpContext, login))
        {
            return NotFound();
        }
        if (login)
        {
            var assertion = await validator.MakeRequestOptionsAsync(null, HttpContext);
            if (assertion.AssertionState is null)
            {
                return BadRequest();
            }
            await SaveAsync(assertion.AssertionState, null);
            return Content(assertion.RequestOptionsJson, "application/json");
        }
        if (!CanEnroll || ValidatedSession is not { } active || !Fresh())
        {
            return StatusCode(403);
        }
        var entity = new PasskeyUserEntity
        {
            Id = active.AccountId.ToString(),
            Name = "Sankrav " + active.AccountId.ToString("N")[..8],
            DisplayName = "Sankrav Account"
        };
        var creation = await validator.MakeCreationOptionsAsync(entity, HttpContext);
        if (creation.AttestationState is null)
        {
            return BadRequest();
        }
        await SaveAsync(creation.AttestationState, active);
        return Content(creation.CreationOptionsJson, "application/json");
    }

    private bool Fresh() =>
        RequireFreshProofOrRedirect(SensitiveOperation.RemoveSignInMethod, "/Account/Passkeys", "passkeys") is null;

    private async Task SaveAsync(string state, AuthenticatedCookieState? active)
    {
        var ticket = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        await using var cmd = database.CreateCommand("""
            WITH expired AS (
                DELETE FROM identity_passkey_challenge WHERE digest IN
                (SELECT digest FROM identity_passkey_challenge WHERE expires<now() ORDER BY expires LIMIT 32)
            )
            INSERT INTO identity_passkey_challenge(digest,rp,purpose,actor,session_digest,state,expires)
            VALUES ($1,$2,$3,$4,$5,$6,now()+interval '2 minutes')
            """);
        BindTicket(cmd, ticket, active);
        cmd.Parameters.AddWithValue(state);
        await cmd.ExecuteNonQueryAsync(Aborted);
        Response.Cookies.Append(Ticket, ticket, new CookieOptions
        {
            Path = "/",
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            MaxAge = TimeSpan.FromMinutes(2)
        });
    }

    private void BindTicket(NpgsqlCommand cmd, string token, AuthenticatedCookieState? active)
    {
        cmd.Parameters.AddWithValue(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
        cmd.Parameters.AddWithValue(Rp);
        cmd.Parameters.AddWithValue(active is null ? "get" : "create");
        cmd.Parameters.AddWithValue((object?)active?.AccountId ?? DBNull.Value);
        cmd.Parameters.AddWithValue(active is null ? DBNull.Value : SHA256.HashData(Encoding.UTF8.GetBytes(active.SessionId)));
    }

    public async Task<IActionResult> OnPostFinishAsync([FromForm] bool login, [FromForm] string credential, [FromForm] string? label)
    {
        if (!await AvailableAsync(HttpContext, login) || Request.Cookies[Ticket] is not { Length: 43 } token
            || credential is not { Length: > 0 and <= 12000 } || (!login && (!CanEnroll || ValidatedSession is null || !Fresh())))
        {
            return BadRequest();
        }
        await using var consume = database.CreateCommand("""
            DELETE FROM identity_passkey_challenge WHERE digest=$1 AND rp=$2 AND purpose=$3
                AND actor IS NOT DISTINCT FROM $4 AND session_digest IS NOT DISTINCT FROM $5 AND expires>clock_timestamp()
            RETURNING state
            """);
        BindTicket(consume, token, login ? null : ValidatedSession);
        if (await consume.ExecuteScalarAsync(Aborted) is not string state)
        {
            return BadRequest();
        }
        if (login)
        {
            return await AuthenticateAsync(credential, state);
        }
        var result = await validator.PerformAttestationAsync(new PasskeyAttestationContext
        {
            HttpContext = HttpContext,
            CredentialJson = credential,
            AttestationState = state
        });
        if (!result.Succeeded || !result.Passkey.IsUserVerified || result.UserEntity.Id != ValidatedSession!.AccountId.ToString())
        {
            return BadRequest();
        }
        return await ChangeAsync(ValidatedSession, result.Passkey, Guid.Empty, label);
    }

    private async Task<IActionResult> AuthenticateAsync(string credential, string state)
    {
        if (AdmissionRedirect(await ResolveTrustedClientAsync(registry)) is { } blocked)
        {
            return blocked;
        }
        var assertion = await validator.PerformAssertionAsync(new PasskeyAssertionContext
        {
            HttpContext = HttpContext,
            CredentialJson = credential,
            AssertionState = state
        });
        if (!assertion.Succeeded || !assertion.Passkey.IsUserVerified)
        {
            return BadRequest();
        }
        var key = assertion.Passkey;
        await using var cmd = database.CreateCommand("""
            WITH subject AS MATERIALIZED (
                SELECT "Id",security_revision,"TwoFactorEnabled" FROM "AspNetUsers"
                WHERE "Id"=$1 AND "Status"='active' AND security_revision=$2
                  AND NOT EXISTS(SELECT FROM identity_mfa_recovery_requirements WHERE actor=$1)
                  AND ("LockoutEnd" IS NULL OR "LockoutEnd"<=now())
                  AND (mfa_lockout_end_utc IS NULL OR mfa_lockout_end_utc<=now())
                  AND EXISTS(SELECT FROM identity_feature_switches WHERE name='passkeys' AND enabled)
                FOR SHARE
            ), accepted AS (
                UPDATE identity_passkey p SET sign_count=$3,backed_up=$4 FROM subject u
                WHERE p.actor=u."Id" AND p.credential_id=$5 AND p.rp=$6 AND p.revoked IS NULL
                    AND (p.sign_count<$3 OR (p.sign_count=0 AND $3=0))
                RETURNING u."Id",u.security_revision,u."TwoFactorEnabled"
            ), audit AS (
                INSERT INTO account_audit(actor,method,outcome,recorded)
                SELECT "Id",'passkey','verified',now() FROM accepted
            )
            SELECT security_revision,"TwoFactorEnabled",now() FROM accepted
            """);
        cmd.Parameters.AddWithValue(assertion.User.Id);
        cmd.Parameters.AddWithValue(assertion.User.SecurityRevision);
        cmd.Parameters.AddWithValue((long)key.SignCount);
        cmd.Parameters.AddWithValue(key.IsBackedUp);
        cmd.Parameters.AddWithValue(key.CredentialId);
        cmd.Parameters.AddWithValue(Rp);
        Application.Accounts.Authentication auth;
        await using (var reader = await cmd.ExecuteReaderAsync(Aborted))
        {
            if (!await reader.ReadAsync(Aborted))
            {
                return BadRequest();
            }
            auth = new(assertion.User.Id, reader.GetInt64(0), "passkey", reader.GetDateTime(2), reader.GetBoolean(1));
        }
        return ReturnUrl == InvitationModel.PagePath ? await CompleteInvitationAsync(auth) : await CompleteAsync(auth);
    }

    private async Task<IActionResult> CompleteInvitationAsync(Application.Accounts.Authentication auth)
    {
        var now = HttpContext.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
        var interaction = InvitationInteraction.Read(HttpContext, now);
        var journey = HttpContext.RequestServices.GetRequiredService<InvitationJourney>();
        if (ValidatedSession != null || interaction is not { Key: null }
            || !Guid.TryParseExact(Request.Form["correlation"], "D", out var id) || interaction.Correlation != id
            || (await journey.InspectAsync(interaction.Ticket, Aborted))?.Owner != auth.Actor)
        {
            return RedirectToPage(InvitationModel.PagePath);
        }
        if (auth.RequiresSecondFactor)
        {
            return ChallengeInvitedAccount(auth, now);
        }
        var result = await CompleteAsync(auth);
        return result is RedirectToPageResult ? RedirectToPage(InvitationModel.PagePath) : result;
    }

    public async Task<IActionResult> OnPostManageAsync([FromForm] Guid id, [FromForm] string? label, [FromForm] bool remove)
    {
        if (id == Guid.Empty || !await AvailableAsync(HttpContext, false) || ValidatedSession is not { } active || !Fresh()
            || (!remove && string.IsNullOrWhiteSpace(label)))
        {
            return BadRequest();
        }
        return await ChangeAsync(active, null, id, remove ? null : label);
    }

    private async Task<IActionResult> ChangeAsync(AuthenticatedCookieState active, UserPasskeyInfo? key, Guid id, string? label)
    {
        if ((key is not null || label is not null) && (string.IsNullOrWhiteSpace(label) || label.Length > 48 || label.Any(char.IsControl)))
        {
            return BadRequest();
        }
        await using var db = await database.OpenConnectionAsync(Aborted);
        await using var tx = await db.BeginTransactionAsync(Aborted);
        await using var cmd = db.CreateCommand();
        cmd.CommandText = Live;
        cmd.Parameters.AddWithValue("actor", active.AccountId);
        cmd.Parameters.AddWithValue("sid", active.SessionId);
        cmd.Parameters.AddWithValue("revision", active.SecurityRevision);
        if (await cmd.ExecuteScalarAsync(Aborted) is null)
        {
            return StatusCode(403);
        }
        cmd.Parameters.AddWithValue("rp", Rp);
        cmd.Parameters.AddWithValue("label", NpgsqlTypes.NpgsqlDbType.Text, (object?)label?.Trim() ?? DBNull.Value);
        if (key is not null)
        {
            cmd.CommandText = """
                INSERT INTO identity_passkey(actor,rp,credential_id,public_key,label,created,sign_count,backup_eligible,backed_up)
                SELECT @actor,@rp,@credential,@public,@label,now(),@count,@eligible,@backed
                WHERE (SELECT count(*) FROM identity_passkey WHERE actor=@actor AND rp=@rp AND revoked IS NULL)<10
                ON CONFLICT DO NOTHING
                """;
            cmd.Parameters.AddWithValue("credential", key.CredentialId);
            cmd.Parameters.AddWithValue("public", key.PublicKey);
            cmd.Parameters.AddWithValue("count", (long)key.SignCount);
            cmd.Parameters.AddWithValue("eligible", key.IsBackupEligible);
            cmd.Parameters.AddWithValue("backed", key.IsBackedUp);
        }
        else
        {
            cmd.CommandText = """
                UPDATE identity_passkey SET label=coalesce(@label,label),revoked=CASE WHEN @label IS NULL THEN now() END
                WHERE id=@id AND actor=@actor AND rp=@rp AND revoked IS NULL
                """;
            cmd.Parameters.AddWithValue("id", id);
        }
        if (await cmd.ExecuteNonQueryAsync(Aborted) != 1)
        {
            return StatusCode(409);
        }
        cmd.CommandText = """
            WITH notices AS (
              INSERT INTO account_delivery(id,actor,sms,payload,due,expires)
              SELECT gen_random_uuid(),actor,kind='phone',notice,now(),now()+interval '1 hour'
              FROM account_contact WHERE actor=@actor AND state='verified' AND purpose='login' AND @action<>'renamed'
            )
            INSERT INTO account_audit(actor,method,outcome,recorded) VALUES (@actor,'passkey',@action,now())
            """;
        cmd.Parameters.AddWithValue("action", key is not null ? "enrolled" : label is null ? "removed" : "renamed");
        await cmd.ExecuteNonQueryAsync(Aborted);
        if (label is null)
        {
            var retention = HttpContext.RequestServices.GetRequiredService<IOptions<SessionsEventsOptions>>().Value.TombstoneRetention;
            var now = HttpContext.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
            if (!await EventOutboxSql.RevokeForPasskeyRemovalAsync(db, active.AccountId, active.SecurityRevision, now, retention, Aborted))
            {
                return StatusCode(409);
            }
        }
        await tx.CommitAsync(Aborted);
        return RedirectToPage(label is null ? "/Account/SignIn" : "/Account/Passkeys");
    }
}
