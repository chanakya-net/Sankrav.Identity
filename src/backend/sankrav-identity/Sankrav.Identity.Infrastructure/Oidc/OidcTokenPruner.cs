using Npgsql;
using Sankrav.Identity.Application.Oidc;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed class OidcTokenPruner(Func<NpgsqlDataSource> databaseFactory, TimeProvider clock) : IOidcTokenPruner
{
    public const string PruneChunkSql = """
        WITH expired_tokens AS (
          DELETE FROM public."OpenIddictTokens"
          WHERE ctid = ANY(ARRAY(
            SELECT ctid FROM public."OpenIddictTokens"
            WHERE "ExpirationDate" IS NOT NULL AND "ExpirationDate" <= @now
            ORDER BY "ExpirationDate", "Id"
            LIMIT @batch_size
          ))
          RETURNING "Id"
        ), auth_candidates AS MATERIALIZED (
          SELECT ctid, "Id" FROM public."OpenIddictAuthorizations"
          WHERE ("Type" = 'ad_hoc' OR "Status" <> 'valid')
            AND "CreationDate" <= @auth_cutoff
          ORDER BY "CreationDate", "Id"
          LIMIT @batch_size
        ), expired_auths AS (
          DELETE FROM public."OpenIddictAuthorizations"
          WHERE ctid = ANY(ARRAY(
            SELECT c.ctid FROM auth_candidates c
            LEFT JOIN LATERAL (
              SELECT 1 AS hit FROM public."OpenIddictTokens" t2
              WHERE t2."AuthorizationId" = c."Id"
              LIMIT 1
            ) live_tok ON true
            WHERE live_tok.hit IS NULL
          ))
          RETURNING "Id"
        )
        SELECT (SELECT count(*) FROM expired_tokens)::int + (SELECT count(*) FROM expired_auths)::int;
        """;

    public async Task<int> PruneExpiredChunkAsync(int batchSize, CancellationToken cancellationToken)
    {
        var bounded = Math.Clamp(batchSize, 1, 2000);
        var now = clock.GetUtcNow();
        var authCutoff = now.AddMinutes(-10);

        await using var cmd = databaseFactory().CreateCommand(PruneChunkSql);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("auth_cutoff", authCutoff);
        cmd.Parameters.AddWithValue("batch_size", bounded);
        var removed = await cmd.ExecuteScalarAsync(cancellationToken);
        return removed is int count ? count : Convert.ToInt32(removed, System.Globalization.CultureInfo.InvariantCulture);
    }
}
