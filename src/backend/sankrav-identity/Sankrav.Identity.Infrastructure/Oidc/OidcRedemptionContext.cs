using System.Globalization;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using OpenIddict.EntityFrameworkCore.Models;
using Sankrav.Identity.Application.Oidc;

using Sankrav.Identity.Infrastructure.Portal;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed record AccountRedemptionSnapshot(
    Guid AccountId,
    string Status,
    long SecurityRevision,
    string? DisplayName,
    string? VerifiedEmail,
    string? VerifiedPhone,
    bool PriorBindingRevoked);

public sealed record PendingSessionBinding(
    string SessionId,
    string ClientId,
    string Product,
    Guid Subject,
    DateTimeOffset AuthTimeUtc,
    string Amr,
    long ExpectedSecurityRevision,
    bool LogoutDeliveryNeeded);

public sealed class OidcRequestStoreContext(NpgsqlDataSource database, TimeProvider clock)
{
    public const string RedemptionReadSql = """
        SELECT
          t."Id", t."ApplicationId", t."AuthorizationId", t."ConcurrencyToken", t."CreationDate",
          t."ExpirationDate", t."Payload", t."Properties", t."RedemptionDate", t."ReferenceId",
          t."Status", t."Subject", t."Type",
          a."Id", a."ApplicationId", a."ConcurrencyToken", a."CreationDate", a."Properties",
          a."Scopes", a."Status", a."Subject", a."Type",
          u."Id", u."Status", u.security_revision, u.display_name,
          COALESCE(ec.original, CASE WHEN u."EmailConfirmed" THEN u."Email" END) AS verified_email,
          COALESCE(pc.original, CASE WHEN u."PhoneNumberConfirmed" THEN u."PhoneNumber" END) AS verified_phone,
          EXISTS(
            SELECT 1 FROM public.identity_session_client_bindings b
            WHERE b.session_id = COALESCE(t."Properties"::jsonb->>'sankrav_sid', a."Properties"::jsonb->>'sankrav_sid')
              AND b.client_id = COALESCE(cr.client_id, @client_id)
              AND b.revoked_at_utc IS NOT NULL
              AND NOT EXISTS (
                SELECT 1 FROM public.identity_product_links l
                WHERE l.product = b.product AND l.actor = b.subject
                  AND l.state = 'active' AND l.updated_at_utc >= b.revoked_at_utc
              )
          ) AS binding_revoked,
          COALESCE(t."Properties"::jsonb->>'sankrav_sid', a."Properties"::jsonb->>'sankrav_sid') AS code_sid,
          cr.client_id AS issued_client_id
        FROM public."OpenIddictTokens" t
        LEFT JOIN public."OpenIddictAuthorizations" a ON a."Id" = t."AuthorizationId"
        LEFT JOIN public.identity_client_registrations cr ON cr.application_id = COALESCE(t."ApplicationId", a."ApplicationId")
        LEFT JOIN public."AspNetUsers" u ON u."Id" = CASE
          WHEN t."Subject" ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
          THEN t."Subject"::uuid
        END
        LEFT JOIN LATERAL (
          SELECT c.original FROM public.account_contact c
          WHERE c.actor = u."Id" AND c.kind = 'email' AND c.state = 'verified'
          ORDER BY c.verified_at DESC NULLS LAST LIMIT 1
        ) ec ON true
        LEFT JOIN LATERAL (
          SELECT c.original FROM public.account_contact c
          WHERE c.actor = u."Id" AND c.kind = 'phone' AND c.state = 'verified'
          ORDER BY c.verified_at DESC NULLS LAST LIMIT 1
        ) pc ON true
        WHERE t."Id" = @token_key
        LIMIT 1;
        """;

    public const string RedemptionReadByReferenceSql = """
        SELECT
          t."Id", t."ApplicationId", t."AuthorizationId", t."ConcurrencyToken", t."CreationDate",
          t."ExpirationDate", t."Payload", t."Properties", t."RedemptionDate", t."ReferenceId",
          t."Status", t."Subject", t."Type",
          a."Id", a."ApplicationId", a."ConcurrencyToken", a."CreationDate", a."Properties",
          a."Scopes", a."Status", a."Subject", a."Type",
          u."Id", u."Status", u.security_revision, u.display_name,
          COALESCE(ec.original, CASE WHEN u."EmailConfirmed" THEN u."Email" END) AS verified_email,
          COALESCE(pc.original, CASE WHEN u."PhoneNumberConfirmed" THEN u."PhoneNumber" END) AS verified_phone,
          EXISTS(
            SELECT 1 FROM public.identity_session_client_bindings b
            WHERE b.session_id = COALESCE(t."Properties"::jsonb->>'sankrav_sid', a."Properties"::jsonb->>'sankrav_sid')
              AND b.client_id = COALESCE(cr.client_id, @client_id)
              AND b.revoked_at_utc IS NOT NULL
              AND NOT EXISTS (
                SELECT 1 FROM public.identity_product_links l
                WHERE l.product = b.product AND l.actor = b.subject
                  AND l.state = 'active' AND l.updated_at_utc >= b.revoked_at_utc
              )
          ) AS binding_revoked,
          COALESCE(t."Properties"::jsonb->>'sankrav_sid', a."Properties"::jsonb->>'sankrav_sid') AS code_sid,
          cr.client_id AS issued_client_id
        FROM public."OpenIddictTokens" t
        LEFT JOIN public."OpenIddictAuthorizations" a ON a."Id" = t."AuthorizationId"
        LEFT JOIN public.identity_client_registrations cr ON cr.application_id = COALESCE(t."ApplicationId", a."ApplicationId")
        LEFT JOIN public."AspNetUsers" u ON u."Id" = CASE
          WHEN t."Subject" ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
          THEN t."Subject"::uuid
        END
        LEFT JOIN LATERAL (
          SELECT c.original FROM public.account_contact c
          WHERE c.actor = u."Id" AND c.kind = 'email' AND c.state = 'verified'
          ORDER BY c.verified_at DESC NULLS LAST LIMIT 1
        ) ec ON true
        LEFT JOIN LATERAL (
          SELECT c.original FROM public.account_contact c
          WHERE c.actor = u."Id" AND c.kind = 'phone' AND c.state = 'verified'
          ORDER BY c.verified_at DESC NULLS LAST LIMIT 1
        ) pc ON true
        WHERE t."ReferenceId" = @token_key
        LIMIT 1;
        """;

    public const string ConditionalConsumeAndBindSql = $"""
        WITH active_subject AS MATERIALIZED (
          SELECT "Id" FROM public."AspNetUsers"
          WHERE "Id" = @subject AND "Status" = 'active' AND security_revision = @expected_revision
          FOR SHARE
        ), active_session AS MATERIALIZED (
          SELECT ps.session_id FROM public.identity_provider_sessions ps
          JOIN active_subject u ON u."Id" = ps.actor
          WHERE ps.session_id = @session_id
            AND ps.revoked_at_utc IS NULL
            AND ps.idle_expires_at_utc > @now
            AND ps.absolute_expires_at_utc > @now
            AND ({SessionLifetimePolicySql.Expiry}) > @now
            AND ps.security_revision = @expected_revision
          FOR SHARE OF ps
        ), admitted_client AS MATERIALIZED (
          SELECT client_id FROM public.identity_client_registrations
          WHERE client_id = @client_id AND NOT disabled AND NOT admission_held AND active_revision=@client_revision
            AND CASE WHEN admission_testing OR EXISTS (
                SELECT 1 FROM public.identity_application_tests x WHERE x.account_id = @subject)
              THEN EXISTS (
                SELECT 1 FROM public.identity_application_tests t
                WHERE t.account_id = @subject AND t.client_id = @client_id
                  AND t.finished_at IS NULL AND t.expires_at > now())
              ELSE true END
          FOR SHARE
        ), admission_controls AS MATERIALIZED (
          SELECT name,enabled FROM public.identity_feature_switches
          WHERE name IN ('client_emergency_disable','mfa_customer_mandatory')
          ORDER BY name FOR SHARE
        ), consumed AS (
          UPDATE public."OpenIddictTokens"
          SET "Status" = 'redeemed',
              "RedemptionDate" = @now,
              "ConcurrencyToken" = @next_concurrency
          WHERE "Id" = @token_id
            AND "Status" = 'valid'
            AND ("ExpirationDate" IS NULL OR "ExpirationDate" > @now)
            AND EXISTS (SELECT 1 FROM active_session)
            AND EXISTS (SELECT 1 FROM admitted_client)
            AND NOT EXISTS (
              SELECT 1 FROM admission_controls
              WHERE enabled AND (name = 'client_emergency_disable'
                OR (name = 'mfa_customer_mandatory' AND NOT (
                  'mfa' = ANY(string_to_array(@amr, ' '))
                  AND string_to_array(@amr, ' ') && ARRAY['totp','recovery'])))
            )
            AND NOT EXISTS (
              SELECT 1 FROM public.identity_session_client_bindings b
              WHERE b.session_id = @session_id
                AND b.client_id = @client_id
                AND b.revoked_at_utc IS NOT NULL
                AND NOT EXISTS (
                  SELECT 1 FROM public.identity_product_links l
                  WHERE l.product = b.product AND l.actor = b.subject
                    AND l.state = 'active' AND l.updated_at_utc >= b.revoked_at_utc
                )
            )
          RETURNING "Id"
        ), bound AS (
          INSERT INTO public.identity_session_client_bindings
            (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
             logout_delivery_needed, created_at_utc, last_issued_at_utc, revoked_at_utc)
          SELECT
            @session_id, @client_id, @product, @subject, @auth_time, @amr, @expected_revision,
            @logout_delivery_needed, @now, @now, NULL
          FROM consumed
          ON CONFLICT (session_id, client_id) DO UPDATE
          SET product = EXCLUDED.product,
              auth_time_utc = EXCLUDED.auth_time_utc,
              amr = EXCLUDED.amr,
              security_revision = EXCLUDED.security_revision,
              logout_delivery_needed = EXCLUDED.logout_delivery_needed,
              last_issued_at_utc = EXCLUDED.last_issued_at_utc,
              revoked_at_utc = NULL
          RETURNING session_id
        )
        SELECT EXISTS(SELECT 1 FROM consumed);
        """;

    public const string ReplayRevokeAndAuditSql = """
        WITH revoke_auth AS (
          UPDATE public."OpenIddictAuthorizations"
          SET "Status" = 'revoked'
          WHERE "Id" = @auth_id AND "Status" <> 'revoked'
          RETURNING "Id"
        ), revoke_tokens AS (
          UPDATE public."OpenIddictTokens"
          SET "Status" = 'revoked'
          WHERE "AuthorizationId" = @auth_id AND "Status" NOT IN ('redeemed', 'revoked')
          RETURNING "Id"
        ), revoke_binding AS (
          UPDATE public.identity_session_client_bindings
          SET revoked_at_utc = COALESCE(revoked_at_utc, @now)
          WHERE @session_id IS NOT NULL AND session_id = @session_id AND client_id = @client_id
          RETURNING session_id
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          VALUES (@subject, 'oidc_token', @outcome, @now)
          RETURNING id
        )
        SELECT (SELECT count(*) FROM revoke_tokens)::int;
        """;

    public const string InvalidateCodeAndAuditSql = """
        WITH invalidated AS (
          UPDATE public."OpenIddictTokens"
          SET "Status" = 'revoked'
          WHERE "Id" = @token_id AND "Status" = 'valid'
          RETURNING "Id"
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          VALUES (@subject, 'oidc_token', @outcome, @now)
          RETURNING id
        )
        SELECT EXISTS(SELECT 1 FROM invalidated);
        """;

    public OpenIddictEntityFrameworkCoreAuthorization? StagedAuthorization { get; set; }
    public OpenIddictEntityFrameworkCoreToken? StagedCode { get; set; }
    public bool CodeBatchCommitted { get; set; }

    public OpenIddictEntityFrameworkCoreToken? LoadedToken { get; private set; }
    public OpenIddictEntityFrameworkCoreAuthorization? LoadedAuthorization { get; private set; }
    public AccountRedemptionSnapshot? AccountSnapshot { get; private set; }
    public PendingSessionBinding? PendingBinding { get; set; }
    public bool ReplayRevoked { get; private set; }
    public bool CodeInvalidated { get; private set; }
    public string? IssuingSessionId { get; set; }
    public long ClientRevision { get; set; }
    public string? RequestClientId { get; set; }
    public string? IssuedClientId { get; private set; }
    public string? RequestSessionId { get; set; }
    public string? RequestTraceId { get; set; }

    public async Task<OpenIddictEntityFrameworkCoreToken?> LoadTokenForRedemptionAsync(
        string tokenKey,
        CancellationToken cancellationToken,
        bool byReferenceId = false)
    {
        if (LoadedToken is not null
            && (string.Equals(LoadedToken.Id, tokenKey, StringComparison.Ordinal)
                || string.Equals(LoadedToken.ReferenceId, tokenKey, StringComparison.Ordinal)))
        {
            return LoadedToken;
        }

        await using var cmd = database.CreateCommand(byReferenceId ? RedemptionReadByReferenceSql : RedemptionReadSql);
        cmd.Parameters.AddWithValue("token_key", tokenKey);
        cmd.Parameters.AddWithValue("client_id", NpgsqlDbType.Text, RequestClientId ?? string.Empty);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        var token = ReadToken(reader);
        var authorization = reader.IsDBNull(13) ? null : ReadAuthorization(reader);
        token.Authorization = authorization;
        LoadedToken = token;
        LoadedAuthorization = authorization;
        AccountSnapshot = reader.IsDBNull(22) ? null : ReadAccountSnapshot(reader);
        if (!reader.IsDBNull(29))
        {
            RequestSessionId = reader.GetString(29);
        }

        if (!reader.IsDBNull(30))
        {
            IssuedClientId = reader.GetString(30);
        }

        return token;
    }

    public async Task<bool> ConsumeAndBindAsync(
        OpenIddictEntityFrameworkCoreToken token,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (PendingBinding is null)
        {
            return false;
        }

        var now = clock.GetUtcNow();
        var nextConcurrency = Guid.NewGuid().ToString("D");
        await using var cmd = database.CreateCommand(ConditionalConsumeAndBindSql);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("next_concurrency", nextConcurrency);
        cmd.Parameters.AddWithValue("token_id", token.Id!);
        cmd.Parameters.AddWithValue("subject", PendingBinding.Subject);
        cmd.Parameters.AddWithValue("expected_revision", PendingBinding.ExpectedSecurityRevision);
        cmd.Parameters.AddWithValue("session_id", PendingBinding.SessionId);
        cmd.Parameters.AddWithValue("client_id", PendingBinding.ClientId);
        cmd.Parameters.AddWithValue("client_revision", ClientRevision);
        cmd.Parameters.AddWithValue("product", PendingBinding.Product);
        cmd.Parameters.AddWithValue("auth_time", PendingBinding.AuthTimeUtc);
        cmd.Parameters.AddWithValue("amr", PendingBinding.Amr);
        cmd.Parameters.AddWithValue("logout_delivery_needed", PendingBinding.LogoutDeliveryNeeded);

        var ok = await cmd.ExecuteScalarAsync(cancellationToken) is true;
        if (ok)
        {
            token.Status = "redeemed";
            token.RedemptionDate = now.UtcDateTime;
            token.ConcurrencyToken = nextConcurrency;
        }

        return ok;
    }

    public async Task<int> RevokeReplayAsync(
        string authorizationId,
        CancellationToken cancellationToken)
    {
        if (ReplayRevoked)
        {
            return 0;
        }

        ReplayRevoked = true;
        var now = clock.GetUtcNow();
        var bindingClientId = IssuedClientId ?? RequestClientId ?? "unknown";
        var presenter = RequestClientId ?? "unknown";
        var traceId = RequestTraceId ?? "unavailable";
        var outcome = string.Equals(presenter, bindingClientId, StringComparison.Ordinal)
            ? $"replay:{bindingClientId}:{traceId}"
            : $"replay:{bindingClientId}:{traceId}:by={presenter}";
        if (outcome.Length > 120)
        {
            outcome = outcome[..120];
        }

        var subject = AccountSnapshot?.AccountId;
        await using var cmd = database.CreateCommand(ReplayRevokeAndAuditSql);
        cmd.Parameters.AddWithValue("auth_id", authorizationId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("session_id", NpgsqlDbType.Text, (object?)RequestSessionId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("client_id", bindingClientId);
        cmd.Parameters.AddWithValue("subject", NpgsqlDbType.Uuid, (object?)subject ?? DBNull.Value);
        cmd.Parameters.AddWithValue("outcome", outcome);
        var count = await cmd.ExecuteScalarAsync(cancellationToken);
        if (LoadedAuthorization is not null
            && string.Equals(LoadedAuthorization.Id, authorizationId, StringComparison.Ordinal))
        {
            LoadedAuthorization.Status = "revoked";
        }

        return count is int value ? value : Convert.ToInt32(count, CultureInfo.InvariantCulture);
    }

    public async Task InvalidateLoadedCodeAsync(string reason, CancellationToken cancellationToken)
    {
        if (CodeInvalidated || ReplayRevoked || LoadedToken?.Id is null || LoadedToken.Status != "valid")
        {
            return;
        }

        CodeInvalidated = true;
        var now = clock.GetUtcNow();
        var clientId = RequestClientId ?? "unknown";
        var traceId = RequestTraceId ?? "unavailable";
        var outcome = $"{reason}:{clientId}:{traceId}";
        if (outcome.Length > 120)
        {
            outcome = outcome[..120];
        }

        await using var cmd = database.CreateCommand(InvalidateCodeAndAuditSql);
        cmd.Parameters.AddWithValue("token_id", LoadedToken.Id);
        cmd.Parameters.AddWithValue("subject", NpgsqlDbType.Uuid, (object?)AccountSnapshot?.AccountId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("outcome", outcome);
        cmd.Parameters.AddWithValue("now", now);
        await cmd.ExecuteScalarAsync(cancellationToken);
        LoadedToken.Status = "revoked";
    }

    private static OpenIddictEntityFrameworkCoreToken ReadToken(NpgsqlDataReader reader) =>
        new()
        {
            Id = reader.GetString(0),
            ConcurrencyToken = reader.IsDBNull(3) ? null : reader.GetString(3),
            CreationDate = reader.IsDBNull(4) ? null : reader.GetDateTime(4),
            ExpirationDate = reader.IsDBNull(5) ? null : reader.GetDateTime(5),
            Payload = reader.IsDBNull(6) ? null : reader.GetString(6),
            Properties = reader.IsDBNull(7) ? null : reader.GetString(7),
            RedemptionDate = reader.IsDBNull(8) ? null : reader.GetDateTime(8),
            ReferenceId = reader.IsDBNull(9) ? null : reader.GetString(9),
            Status = reader.IsDBNull(10) ? null : reader.GetString(10),
            Subject = reader.IsDBNull(11) ? null : reader.GetString(11),
            Type = reader.IsDBNull(12) ? null : reader.GetString(12),
            Application = reader.IsDBNull(1)
                ? null
                : new OpenIddictEntityFrameworkCoreApplication { Id = reader.GetString(1) },
        };

    private static OpenIddictEntityFrameworkCoreAuthorization ReadAuthorization(NpgsqlDataReader reader) =>
        new()
        {
            Id = reader.GetString(13),
            ConcurrencyToken = reader.IsDBNull(15) ? null : reader.GetString(15),
            CreationDate = reader.IsDBNull(16) ? null : reader.GetDateTime(16),
            Properties = reader.IsDBNull(17) ? null : reader.GetString(17),
            Scopes = reader.IsDBNull(18) ? null : reader.GetString(18),
            Status = reader.IsDBNull(19) ? null : reader.GetString(19),
            Subject = reader.IsDBNull(20) ? null : reader.GetString(20),
            Type = reader.IsDBNull(21) ? null : reader.GetString(21),
            Application = reader.IsDBNull(14)
                ? null
                : new OpenIddictEntityFrameworkCoreApplication { Id = reader.GetString(14) },
        };

    private static AccountRedemptionSnapshot ReadAccountSnapshot(NpgsqlDataReader reader)
    {
        var email = reader.IsDBNull(26) ? null : reader.GetString(26);
        var phone = reader.IsDBNull(27) ? null : reader.GetString(27);
        return new AccountRedemptionSnapshot(
            reader.GetGuid(22),
            reader.GetString(23),
            reader.GetInt64(24),
            reader.IsDBNull(25) ? null : reader.GetString(25),
            email,
            phone,
            reader.GetBoolean(28));
    }

    public static AccountClaimsSnapshot ToClaimsSnapshot(AccountRedemptionSnapshot account)
    {
        ArgumentNullException.ThrowIfNull(account);
        return new(
            account.AccountId,
            account.SecurityRevision,
            account.DisplayName,
            account.VerifiedEmail,
            !string.IsNullOrWhiteSpace(account.VerifiedEmail),
            account.VerifiedPhone,
            !string.IsNullOrWhiteSpace(account.VerifiedPhone));
    }
}
