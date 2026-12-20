using System.Security.Cryptography;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;

namespace Sankrav.Identity.Infrastructure.Events;

internal static class LifecycleCommand
{
    internal static RevisionTransitionWrite Disable(Guid accountId, string reason, string actor) =>
        new(
            accountId, null, ["active", "pending"], "disabled",
            RevokeSessions: true, DisconnectLinks: false, "account_disabled",
            LifecycleEventTypes.AccountDisabled, LifecycleEventTypes.RevocationPriority,
            "subject", "lifecycle", FormatOutcome("disabled", reason, actor));

    internal static RevisionTransitionWrite Enable(Guid accountId, string reason, string actor) =>
        new(
            accountId, null, ["disabled"], "active",
            RevokeSessions: false, DisconnectLinks: false, string.Empty,
            LifecycleEventTypes.AccountEnabled, LifecycleEventTypes.StandardPriority,
            null, "lifecycle", FormatOutcome("enabled", reason, actor));

    internal static RevisionTransitionWrite Close(Guid accountId, string reason, string actor) =>
        new(
            accountId, null, ["pending", "active", "disabled"], "closed",
            RevokeSessions: true, DisconnectLinks: true, "account_closed",
            LifecycleEventTypes.AccountClosed, LifecycleEventTypes.RevocationPriority,
            "subject", "lifecycle", FormatOutcome("closed", reason, actor));

    internal static void BindTransition(NpgsqlCommand cmd, RevisionTransitionWrite req, DateTimeOffset now, TimeSpan retention)
    {
        var p = cmd.Parameters;
        p.AddWithValue("now", now);
        p.AddWithValue("retainUntil", now.Add(retention));
        p.AddWithValue("owner", req.Actor);
        p.AddWithValue("rev", NpgsqlDbType.Bigint, (object?)req.ExpectedRevision ?? DBNull.Value);
        p.Add(new NpgsqlParameter("allowed_statuses", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = req.AllowedStatuses });
        p.AddWithValue("next_status", NpgsqlDbType.Text, (object?)req.NextStatus ?? DBNull.Value);
        p.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        p.AddWithValue("revoke_sessions", req.RevokeSessions);
        p.AddWithValue("disconnect_links", req.DisconnectLinks);
        p.AddWithValue("revoke_reason", req.RevokeReason);
        p.AddWithValue("event_type", req.EventType);
        p.AddWithValue("priority", req.Priority);
        p.AddWithValue("logout_scope", NpgsqlDbType.Varchar, (object?)req.LogoutScope ?? DBNull.Value);
        p.AddWithValue("audit_method", req.AuditMethod);
        p.AddWithValue("audit_outcome", req.AuditOutcome);
    }

    internal static string FormatOutcome(string action, string reason, string actor)
    {
        var raw = $"{action}:{actor?.Trim()}:{reason?.Trim()}";
        return raw.Length <= 120 ? raw : raw[..120];
    }
}
