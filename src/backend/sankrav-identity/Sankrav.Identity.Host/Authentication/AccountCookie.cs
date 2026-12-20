using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Portal;

namespace Sankrav.Identity.Host.Authentication;

internal sealed class AccountCookie(
    NpgsqlDataSource database,
    IOptions<PortalOptions> portalOptions,
    TimeProvider clock) : CookieAuthenticationEvents
{
    public const string ValidatedStateKey = "Sankrav.Identity.AccountCookieState";

    // Single round-trip validation read (Spec §13.4): loads account, verified contacts, provider session,
    // and optional client binding, and conditionally touches last_seen_at_utc when older than threshold.
    internal const string ValidateSql = $"""
        WITH touched AS (
          UPDATE public.identity_provider_sessions ps
          SET last_seen_at_utc = @now,
              idle_expires_at_utc = CASE
                WHEN ps.mode = 'remembered' THEN LEAST(ps.absolute_expires_at_utc, ({SessionLifetimePolicySql.Expiry}), @now + @idle_ext)
                ELSE ps.idle_expires_at_utc
              END
          WHERE ps.session_id = @sid
            AND ps.actor = @id
            AND ps.revoked_at_utc IS NULL
            AND ps.idle_expires_at_utc > @now
            AND ps.absolute_expires_at_utc > @now
            AND ({SessionLifetimePolicySql.Expiry}) > @now
            AND ps.last_seen_at_utc <= @touch_cutoff
          RETURNING ps.session_id, ps.auth_time_utc, ps.amr, ps.mode, ps.idle_expires_at_utc
        ), sess AS (
          SELECT session_id, auth_time_utc, amr, mode, idle_expires_at_utc,
            NULL::timestamptz AS revoked_at_utc, true AS live, true AS touched
          FROM touched
          UNION ALL
          SELECT ps.session_id, ps.auth_time_utc, ps.amr, ps.mode, ps.idle_expires_at_utc, ps.revoked_at_utc,
            (ps.revoked_at_utc IS NULL AND ps.idle_expires_at_utc > @now AND ps.absolute_expires_at_utc > @now
              AND ({SessionLifetimePolicySql.Expiry}) > @now) AS live,
            false AS touched
          FROM public.identity_provider_sessions ps
          WHERE ps.session_id = @sid AND ps.actor = @id AND NOT EXISTS (SELECT 1 FROM touched)
          LIMIT 1
        )
        SELECT
          u."EmailConfirmed" OR ec.original IS NOT NULL AS email_verified,
          CASE WHEN @client_id IS NOT NULL THEN EXISTS(
            SELECT 1 FROM public.identity_session_client_bindings b
            LEFT JOIN public.identity_product_links l ON l.product = b.product AND l.actor = b.subject
            WHERE b.session_id = @sid AND b.client_id = @client_id AND b.revoked_at_utc IS NOT NULL
              AND (l.state IS NULL OR l.state <> 'active' OR l.updated_at_utc < b.revoked_at_utc)
          ) ELSE false END AS binding_revoked,
          CASE WHEN @client_id IS NOT NULL THEN EXISTS(
            SELECT 1 FROM public.identity_session_client_bindings b
            WHERE b.session_id = @sid AND b.client_id = @client_id AND b.revoked_at_utc IS NULL
          ) ELSE true END AS has_active_binding,
          u."TwoFactorEnabled",
          u.display_name,
          COALESCE(ec.original, CASE WHEN u."EmailConfirmed" THEN u."Email" END) AS verified_email,
          COALESCE(pc.normalized, pc.original, CASE WHEN u."PhoneNumberConfirmed" THEN u."PhoneNumber" END) AS verified_phone,
          u."Language",
          s.session_id IS NOT NULL AS has_session_row,
          COALESCE(s.live, true) AS session_live,
          s.auth_time_utc,
          s.amr,
          COALESCE(s.mode, @cookie_mode) AS session_mode,
          u."PasswordHash" IS NOT NULL AS has_password,
          s.idle_expires_at_utc,
          COALESCE(s.touched, false) AS was_touched
        FROM public."AspNetUsers" u
        LEFT JOIN sess s ON true
        LEFT JOIN LATERAL (
          SELECT c.original FROM public.account_contact c
          WHERE c.actor = u."Id" AND c.kind = 'email' AND c.state = 'verified' AND c.purpose = 'login'
          ORDER BY c.verified_at DESC NULLS LAST LIMIT 1
        ) ec ON true
        LEFT JOIN LATERAL (
          SELECT c.original, c.normalized FROM public.account_contact c
          WHERE c.actor = u."Id" AND c.kind = 'phone' AND c.state = 'verified' AND c.purpose = 'login'
          ORDER BY c.verified_at DESC NULLS LAST LIMIT 1
        ) pc ON true
        WHERE u."Id" = @id AND u.security_revision = @rev AND u."Status" = 'active'
        LIMIT 1
        """;

    private sealed record ParsedCookieClaims(
        Guid Id,
        long Revision,
        string Sid,
        long AuthTimeSeconds,
        string[] Amr,
        string Mode);

    public override async Task ValidatePrincipal(CookieValidatePrincipalContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Request.Path.StartsWithSegments("/connect/token", StringComparison.OrdinalIgnoreCase)
            || context.Request.Path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase)
            || context.Request.Path.StartsWithSegments("/api/v1", StringComparison.OrdinalIgnoreCase)
            || context.Request.Path.StartsWithSegments("/api/v2", StringComparison.OrdinalIgnoreCase))
        {
            context.RejectPrincipal();
            return;
        }

        var parsed = TryParseClaims(context.Principal);
        if (parsed is null)
        {
            context.RejectPrincipal();
            return;
        }

        var authorizeClientId = await ResolveAuthorizeClientIdAsync(context.Request, context.HttpContext.RequestAborted);
        var now = clock.GetUtcNow();
        var cfg = portalOptions.Value;

        await using var command = database.CreateCommand(ValidateSql);
        command.Parameters.AddWithValue("id", parsed.Id);
        command.Parameters.AddWithValue("rev", parsed.Revision);
        command.Parameters.AddWithValue("sid", parsed.Sid);
        command.Parameters.AddWithValue("client_id", NpgsqlDbType.Text, (object?)authorizeClientId ?? DBNull.Value);
        command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("touch_cutoff", now.AddMinutes(-Math.Max(1, cfg.SessionTouchThresholdMinutes)));
        command.Parameters.AddWithValue("idle_ext", TimeSpan.FromDays(Math.Max(1, cfg.RememberedIdleDays)));
        command.Parameters.AddWithValue("cookie_mode", parsed.Mode);

        await using var reader = await command.ExecuteReaderAsync(context.HttpContext.RequestAborted);
        if (!await reader.ReadAsync(context.HttpContext.RequestAborted))
        {
            context.RejectPrincipal();
            return;
        }

        var hasSessionRow = reader.GetBoolean(8);
        if (!hasSessionRow || !reader.GetBoolean(9))
        {
            context.RejectPrincipal();
            return;
        }

        var authTime = hasSessionRow && !reader.IsDBNull(10)
            ? reader.GetFieldValue<DateTimeOffset>(10)
            : DateTimeOffset.FromUnixTimeSeconds(parsed.AuthTimeSeconds);
        var amr = hasSessionRow && !reader.IsDBNull(11) ? reader.GetFieldValue<string[]>(11) : parsed.Amr;
        var email = reader.IsDBNull(5) ? null : reader.GetString(5);
        var phone = reader.IsDBNull(6) ? null : reader.GetString(6);
        var masked = !string.IsNullOrWhiteSpace(email) ? ContactMasker.MaskEmail(email)
            : !string.IsNullOrWhiteSpace(phone) ? ContactMasker.MaskPhone(phone) : null;

        var sessionMode = reader.GetString(12);
        var hasPassword = reader.GetBoolean(13);
        var idleExpires = reader.IsDBNull(14) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(14);
        MaybeRenewRememberedCookie(context, sessionMode, idleExpires, reader.GetBoolean(15), now);

        context.HttpContext.Items[ValidatedStateKey] = new AuthenticatedCookieState(
            parsed.Id,
            parsed.Sid,
            authTime,
            amr,
            parsed.Revision,
            reader.GetBoolean(0),
            reader.GetBoolean(1),
            reader.GetBoolean(2),
            reader.GetBoolean(3),
            sessionMode,
            reader.IsDBNull(4) ? null : reader.GetString(4),
            masked,
            reader.IsDBNull(7) ? null : reader.GetString(7),
            hasPassword,
            email,
            phone);
    }

    private void MaybeRenewRememberedCookie(
        CookieValidatePrincipalContext context,
        string sessionMode,
        DateTimeOffset? idleExpires,
        bool wasTouched,
        DateTimeOffset now)
    {
        if (!string.Equals(sessionMode, SessionModes.Remembered, StringComparison.Ordinal)
            || idleExpires is not { } newExpires)
        {
            return;
        }

        var threshold = TimeSpan.FromMinutes(Math.Max(1, portalOptions.Value.SessionTouchThresholdMinutes));
        var currentExpires = context.Properties.ExpiresUtc;
        if (!wasTouched && currentExpires.HasValue && newExpires <= currentExpires.Value + threshold)
        {
            return;
        }

        context.Properties.IsPersistent = true;
        context.Properties.IssuedUtc = now;
        context.Properties.ExpiresUtc = newExpires;
        context.ShouldRenew = true;
    }

    private static async Task<string?> ResolveAuthorizeClientIdAsync(
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        if (!request.Path.StartsWithSegments("/connect/authorize", StringComparison.OrdinalIgnoreCase, out var remaining)
            || (remaining.HasValue && remaining != "/"))
        {
            return null;
        }

        var candidate = request.Query["client_id"].FirstOrDefault()?.Trim();
        if (string.IsNullOrEmpty(candidate)
            && HttpMethods.IsPost(request.Method)
            && request.HasFormContentType)
        {
            var form = await request.ReadFormAsync(cancellationToken);
            candidate = form["client_id"].FirstOrDefault()?.Trim();
        }

        return string.IsNullOrEmpty(candidate) ? null : candidate;
    }

    private static ParsedCookieClaims? TryParseClaims(ClaimsPrincipal? user)
    {
        if (!Guid.TryParse(user?.FindFirstValue(ClaimTypes.NameIdentifier), out var id)
            || !long.TryParse(user?.FindFirstValue("security_revision"), CultureInfo.InvariantCulture, out var revision))
        {
            return null;
        }

        var sid = user!.FindFirstValue("sid");
        if (string.IsNullOrWhiteSpace(sid)
            || !long.TryParse(user.FindFirstValue("auth_time"), CultureInfo.InvariantCulture, out var authTimeSeconds)
            || authTimeSeconds <= 0)
        {
            return null;
        }

        var amr = user.FindAll("amr")
            .Select(c => c.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var mode = SessionModes.Normalize(user.FindFirstValue("session_mode"));
        // Never fabricate authentication method assurance when amr is absent.
        return amr.Length == 0 ? null : new ParsedCookieClaims(id, revision, sid, authTimeSeconds, amr, mode);
    }
}
