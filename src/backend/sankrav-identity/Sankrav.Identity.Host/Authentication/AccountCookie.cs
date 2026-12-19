using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Oidc;

namespace Sankrav.Identity.Host.Authentication;

internal sealed class AccountCookie(NpgsqlDataSource database) : CookieAuthenticationEvents
{
    public const string ValidatedStateKey = "Sankrav.Identity.AccountCookieState";

    private const string ValidateSql = """
        SELECT
          u."EmailConfirmed" OR EXISTS(
            SELECT 1 FROM public.account_contact c
            WHERE c.actor = u."Id" AND c.kind = 'email' AND c.state = 'verified'
          ) AS email_verified,
          CASE WHEN @client_id IS NOT NULL THEN EXISTS(
            SELECT 1 FROM public.identity_session_client_bindings b
            WHERE b.session_id = @sid AND b.client_id = @client_id AND b.revoked_at_utc IS NOT NULL
          ) ELSE false END AS binding_revoked
        FROM public."AspNetUsers" u
        WHERE u."Id" = @id AND u.security_revision = @rev AND u."Status" = 'active'
        LIMIT 1
        """;

    private sealed record ParsedCookieClaims(Guid Id, long Revision, string Sid, long AuthTimeSeconds, string[] Amr);

    public override async Task ValidatePrincipal(CookieValidatePrincipalContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Request.Path.StartsWithSegments("/connect/token", StringComparison.OrdinalIgnoreCase)
            || context.Request.Path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase))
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

        await using var command = database.CreateCommand(ValidateSql);
        command.Parameters.AddWithValue("id", parsed.Id);
        command.Parameters.AddWithValue("rev", parsed.Revision);
        command.Parameters.AddWithValue("sid", parsed.Sid);
        command.Parameters.AddWithValue("client_id", NpgsqlDbType.Text, (object?)authorizeClientId ?? DBNull.Value);

        await using var reader = await command.ExecuteReaderAsync(context.HttpContext.RequestAborted);
        if (!await reader.ReadAsync(context.HttpContext.RequestAborted))
        {
            context.RejectPrincipal();
            return;
        }

        context.HttpContext.Items[ValidatedStateKey] = new AuthenticatedCookieState(
            parsed.Id,
            parsed.Sid,
            DateTimeOffset.FromUnixTimeSeconds(parsed.AuthTimeSeconds),
            parsed.Amr,
            parsed.Revision,
            reader.GetBoolean(0),
            reader.GetBoolean(1));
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
        // Never fabricate authentication method assurance when amr is absent.
        return amr.Length == 0 ? null : new ParsedCookieClaims(id, revision, sid, authTimeSeconds, amr);
    }
}
