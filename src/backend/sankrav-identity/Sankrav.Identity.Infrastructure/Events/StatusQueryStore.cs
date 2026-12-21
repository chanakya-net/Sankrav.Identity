using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;

using Sankrav.Identity.Infrastructure.Portal;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class StatusQueryStore(
    NpgsqlDataSource database,
    IOptions<SessionsEventsOptions> options,
    TimeProvider clock, ServiceAdmission? admission = null) : IStatusQueryService
{
    // Exactly 1 DB round trip for batch sizes 1..200 and 0 writes (PM1).
    // Uses covering index ix_identity_session_client_bindings_product_sid (product, session_id).
    internal const string BatchStatusSql = $"""
        WITH {ServiceAdmission.Status}, req AS (
          SELECT idx::int AS idx, sub_id, sid
          FROM unnest(@subs::uuid[], @sids::text[]) WITH ORDINALITY AS t(sub_id, sid, idx)
        )
        SELECT
          req.idx,
          CASE
            WHEN NOT EXISTS(SELECT FROM current_service) THEN 'unknown_or_foreign'
            WHEN b.session_id IS NULL OR ps.session_id IS NULL OR u."Id" IS NULL THEN 'unknown_or_foreign'
            WHEN l.state = 'disconnected' THEN 'disconnected'
            WHEN u."Status" <> 'active' THEN 'account_inactive'
            WHEN b.revoked_at_utc IS NOT NULL OR ps.revoked_at_utc IS NOT NULL THEN 'revoked'
            WHEN ps.security_revision <> u.security_revision THEN 'revoked'
            WHEN LEAST(ps.idle_expires_at_utc, ps.absolute_expires_at_utc,
                ({SessionLifetimePolicySql.Expiry})) <= @now THEN 'expired'
            ELSE 'active'
          END AS state_category,
          u.security_revision,
          LEAST(ps.idle_expires_at_utc, ps.absolute_expires_at_utc,
            ({SessionLifetimePolicySql.Expiry})) AS expires_at,
          u.contact_version
        FROM req
        LEFT JOIN public.identity_session_client_bindings b
          ON b.product = @product AND b.session_id = req.sid AND b.subject = req.sub_id
        LEFT JOIN public.identity_provider_sessions ps
          ON ps.session_id = b.session_id AND ps.actor = b.subject
        LEFT JOIN public."AspNetUsers" u
          ON u."Id" = b.subject
        LEFT JOIN public.identity_product_links l
          ON l.product = @product AND l.actor = b.subject
        ORDER BY req.idx
        """;

    public async Task<ErrorOr<StatusBatchEvaluation>> QueryAsync(
        string product,
        IReadOnlyList<Binding> items,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(items);
        var maxLimit = Math.Clamp(options.Value.StatusBatchLimit, 1, Profile.StatusLimit);
        if (string.IsNullOrWhiteSpace(product) || items.Count == 0)
        {
            return Errors.Events.InvalidRequest;
        }

        if (items.Count > maxLimit)
        {
            return Errors.Events.BatchLimitExceeded;
        }

        var normalizedProduct = product.Trim().ToLowerInvariant();
        var now = clock.GetUtcNow();
        var results = new Status[items.Count];
        var inactiveCategories = new List<string>(items.Count);

        var parsed = TryCollectQueryInputs(items, results, inactiveCategories);
        if (parsed is null)
        {
            return Errors.Events.InvalidRequest;
        }

        if (parsed.Value.Indices.Count == 0)
        {
            return new StatusBatchEvaluation(results, now, inactiveCategories);
        }

        try
        {
            await ExecuteBatchReadAsync(normalizedProduct, now, parsed.Value, results, inactiveCategories, cancellationToken);
            return new StatusBatchEvaluation(results, now, inactiveCategories);
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    private static (List<int> Indices, List<Guid> Subs, List<string> Sids)? TryCollectQueryInputs(
        IReadOnlyList<Binding> items,
        Status[] results,
        List<string> inactiveCategories)
    {
        var indices = new List<int>(items.Count);
        var subs = new List<Guid>(items.Count);
        var sids = new List<string>(items.Count);

        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            if (item is null || string.IsNullOrWhiteSpace(item.Sub) || string.IsNullOrWhiteSpace(item.Sid)
                || item.Sub.Length > 128 || item.Sid.Length > 128)
            {
                return null;
            }

            if (Guid.TryParseExact(item.Sub, "D", out var parsedSub) || Guid.TryParse(item.Sub, out parsedSub))
            {
                indices.Add(i);
                subs.Add(parsedSub);
                sids.Add(item.Sid);
            }
            else
            {
                results[i] = new Status(Active: false);
                inactiveCategories.Add("unknown_or_foreign");
            }
        }

        return (indices, subs, sids);
    }

    private async Task ExecuteBatchReadAsync(
        string product,
        DateTimeOffset now,
        (List<int> Indices, List<Guid> Subs, List<string> Sids) inputs,
        Status[] results,
        List<string> inactiveCategories,
        CancellationToken cancellationToken)
    {
        await using var cmd = database.CreateCommand(BatchStatusSql);
        ServiceAdmission.Bind(cmd, admission);
        cmd.Parameters.AddWithValue("product", product);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.Add(new NpgsqlParameter("subs", NpgsqlDbType.Array | NpgsqlDbType.Uuid) { Value = inputs.Subs.ToArray() });
        cmd.Parameters.Add(new NpgsqlParameter("sids", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = inputs.Sids.ToArray() });

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var targetIndex = inputs.Indices[reader.GetInt32(0) - 1];
            var category = reader.GetString(1);
            if (string.Equals(category, "active", StringComparison.Ordinal))
            {
                results[targetIndex] = new Status(
                    Active: true,
                    Revision: reader.GetInt64(2),
                    ExpiresAt: reader.GetFieldValue<DateTimeOffset>(3).ToUnixTimeSeconds(),
                    ContactVersion: reader.GetInt64(4));
            }
            else
            {
                results[targetIndex] = new Status(Active: false);
                inactiveCategories.Add(category);
            }
        }

        for (var i = 0; i < results.Length; i++)
        {
            results[i] ??= new Status(Active: false);
        }
    }
}
