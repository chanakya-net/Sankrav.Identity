using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using Sankrav.Identity.Infrastructure.Portal;
using NpgsqlTypes;

namespace Sankrav.Identity.Admin;

internal sealed record SessionPointer(string Sid, DateTime Created, string Purpose);
internal sealed record Impact(string Product, string Client, bool Logout);
internal sealed record SessionView(
    string SessionRef, string Label, string Mode, string Method, DateTime Issued, DateTime LastSeen,
    DateTime Expires, DateTime AbsoluteExpires, bool Active, Impact[] Clients, string Version);
internal sealed record SessionReview(Guid OperationId, string Reason);
internal sealed record SessionDecision(Guid OperationId, string Reason, string ExpectedVersion, string ReviewRef);

internal sealed class SessionInquiry(IDataProtectionProvider keys, OperatorContext actor, string environment)
{
    private const string Live = $"""
        (u."Status"='active' AND ps.security_revision=u.security_revision AND ps.revoked_at_utc IS NULL
         AND least(ps.idle_expires_at_utc,ps.absolute_expires_at_utc,({SessionLifetimePolicySql.Expiry}))>statement_timestamp())
        """;

    private const string Projection = $"""
        SELECT ps.session_id,ps.created_at_utc,ps.device_label,ps.mode,ps.amr,ps.last_seen_at_utc,
               least(ps.idle_expires_at_utc,ps.absolute_expires_at_utc,({SessionLifetimePolicySql.Expiry})),
               least(ps.absolute_expires_at_utc,({SessionLifetimePolicySql.Expiry})),
               ps.auth_time_utc,ps.security_revision,
               COALESCE((SELECT json_agg(json_build_object('Product',b.product,'Client',b.client_id,'Logout',b.logout_delivery_needed)
                    ORDER BY b.product,b.client_id)
                 FROM identity_session_client_bindings b WHERE b.subject=ps.actor AND b.session_id=ps.session_id
                 AND (b.revoked_at_utc IS NULL OR ps.revoked_at_utc IS NOT NULL)), '[]')::text,
        """ + Live + """
         FROM identity_provider_sessions ps JOIN "AspNetUsers" u ON u."Id"=ps.actor
         WHERE ps.actor=@subject AND (@global OR (
            EXISTS(SELECT 1 FROM identity_session_client_bindings b WHERE b.subject=ps.actor AND b.session_id=ps.session_id)
            AND NOT EXISTS(SELECT 1 FROM identity_session_client_bindings b
                WHERE b.subject=ps.actor AND b.session_id=ps.session_id AND NOT (b.product=ANY(@scope)))))
        """;

    private IDataProtector Protector(Guid subject, string purpose) =>
        keys.CreateProtector("Session.v1", environment, actor.Id.ToString(), actor.Version.ToString(), subject.ToString(), purpose);

    internal string Seal<T>(Guid subject, string purpose, T data) => Protector(subject, purpose).Protect(JsonSerializer.Serialize(data));

    internal T? Read<T>(Guid subject, string purpose, string? token) where T : class
    {
        if (token is not { Length: > 0 and <= 4096 })
        {
            return null;
        }
        try
        {
            return JsonSerializer.Deserialize<T>(Protector(subject, purpose).Unprotect(token));
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    internal async Task<IResult> ListAsync(NpgsqlConnection db, Guid subject, string state, string? cursor, CancellationToken ct)
    {
        var after = Read<SessionPointer>(subject, "page", cursor);
        if (state is not ("active" or "ended") || (cursor is not null && after?.Purpose != state))
        {
            return Results.BadRequest();
        }
        await using var cmd = Query(db, subject);
        cmd.CommandText += " AND " + Live + " = @active " +
            (after is null ? "" : " AND (ps.created_at_utc,ps.session_id)<(@issued,@sid)") +
            " ORDER BY ps.created_at_utc DESC,ps.session_id DESC LIMIT 26";
        cmd.Parameters.AddWithValue("active", state == "active");
        if (after is not null)
        {
            cmd.Parameters.AddWithValue("issued", after.Created);
            cmd.Parameters.AddWithValue("sid", after.Sid);
        }
        var items = new List<SessionView>(25);
        SessionPointer? last = null;
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            if (items.Count == 25)
            {
                return Results.Ok(new { items, next = Seal(subject, "page", last) });
            }
            last = new(reader.GetString(0), reader.GetDateTime(1), state);
            items.Add(Project(reader, Seal(subject, "target", last)));
        }
        return Results.Ok(new { items });
    }

    internal async Task<SessionView?> FindAsync(
        NpgsqlConnection db, Guid subject, SessionPointer target, string reference, CancellationToken ct)
    {
        await using var cmd = Query(db, subject);
        cmd.CommandText += " AND ps.session_id=@sid AND ps.created_at_utc=@issued";
        cmd.Parameters.AddWithValue("sid", target.Sid);
        cmd.Parameters.AddWithValue("issued", target.Created);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Project(reader, reference) : null;
    }

    private NpgsqlCommand Query(NpgsqlConnection db, Guid subject)
    {
        var cmd = db.CreateCommand();
        cmd.CommandText = Projection;
        cmd.Parameters.AddWithValue("subject", subject);
        cmd.Parameters.AddWithValue("global", actor.Global);
        cmd.Parameters.AddWithValue("scope", NpgsqlDbType.Array | NpgsqlDbType.Text, actor.ProductScopes);
        return cmd;
    }

    private static SessionView Project(NpgsqlDataReader reader, string reference)
    {
        var methods = reader.GetFieldValue<string[]>(4);
        var method = methods.Contains("mfa") || methods.Contains("otp") ? "MFA" : methods.Contains("password") ? "Password" : "Other";
        var clients = JsonSerializer.Deserialize<Impact[]>(reader.GetString(10))!;
        var digest = SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            issued = reader.GetDateTime(1),
            auth = reader.GetDateTime(8),
            revision = reader.GetInt64(9),
            clients,
            methods
        }));
        var label = reader.GetString(2);
        return new(reference, SafeLabel(label), reader.GetString(3), method, reader.GetDateTime(1), reader.GetDateTime(5),
            reader.GetDateTime(6), reader.GetDateTime(7), reader.GetBoolean(11), clients, Convert.ToHexString(digest));
    }

    private static string SafeLabel(string label) =>
        label is { Length: > 0 and <= 48 } && label.All(c => char.IsLetterOrDigit(c) || " -().".Contains(c))
            ? label : "Browser";
}
