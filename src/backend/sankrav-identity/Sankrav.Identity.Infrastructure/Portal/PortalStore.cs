using System.Text.Json;
using System.Text.Json.Serialization;
using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Infrastructure.Portal;

internal sealed record ContactRowDto(Guid Id, string Kind, string Original, string State, DateTimeOffset? VerifiedAt);
internal sealed record FactorRowDto(Guid Id, string Method, string Label, DateTimeOffset EnrolledAtUtc);
internal sealed record AlertRowDto(Guid Id, string Method, string Outcome, DateTimeOffset Recorded);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(ContactRowDto[]))]
[JsonSerializable(typeof(FactorRowDto[]))]
[JsonSerializable(typeof(AlertRowDto[]))]
internal sealed partial class PortalStoreJsonContext : JsonSerializerContext;

internal sealed class PortalStore(
    NpgsqlDataSource database,
    CredentialWriter credentials,
    IPortalLocalizer localizer,
    IOptions<PortalOptions> portalOptions,
    TimeProvider clock) : IPortalOperations
{
    internal const string PersonalDetailsSql = """
        SELECT u."Id", COALESCE(u.display_name, ''), u.given_name, u.family_name, u."Language",
          u."ProfileVersion", u.security_revision,
          COALESCE((
            SELECT json_agg(json_build_object(
              'id', c.id, 'kind', c.kind, 'original', c.original, 'state', c.state, 'verifiedAt', c.verified_at
            ) ORDER BY c.state DESC, c.kind)
            FROM public.account_contact c
            WHERE c.actor = u."Id" AND c.purpose = 'login' AND c.state IN ('verified', 'pending')
          ), '[]'::json)::text AS contacts_json
        FROM public."AspNetUsers" u
        WHERE u."Id" = @actor AND u."Status" = 'active'
        LIMIT 1
        """;

    internal const string UpdateProfileSql = """
        WITH updated AS (
          UPDATE public."AspNetUsers"
          SET display_name = @display_name,
              given_name = @given_name,
              family_name = @family_name,
              "Language" = @language,
              "ProfileVersion" = "ProfileVersion" + 1,
              "UpdatedAtUtc" = @now
          WHERE "Id" = @actor AND "Status" = 'active'
          RETURNING "Id" AS actor, "ProfileVersion" AS version, security_revision AS revision
        ), affected_products AS MATERIALIZED (
          SELECT DISTINCT product
          FROM (
            SELECT l.product FROM public.identity_product_links l
            JOIN updated u ON l.actor = u.actor
            WHERE l.state = 'active'
            UNION
            SELECT b.product FROM public.identity_session_client_bindings b
            JOIN updated u ON b.subject = u.actor
            WHERE b.product <> '' AND b.revoked_at_utc IS NULL
          ) src
          ORDER BY product
        ), bumped_counters AS (
          INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
          SELECT ap.product, 1, @now
          FROM affected_products ap
          ON CONFLICT (product) DO UPDATE
          SET last_position = public.identity_product_stream_counters.last_position + 1,
              updated_at_utc = EXCLUDED.updated_at_utc
          RETURNING product, last_position
        ), outbox_rows AS (
          INSERT INTO public.identity_event_outbox
            (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
             payload_json, priority, origin_product, logout_scope, logout_sid, status, attempts, next_attempt_at_utc)
          SELECT
            gen_random_uuid(), bc.product, bc.last_position, u.actor, 'ProfileChanged', @now, 1,
            json_build_object('profileVersion', u.version)::text, 10, NULL, NULL, NULL, 'pending', 0, @now
          FROM updated u
          CROSS JOIN bumped_counters bc
          RETURNING id
        ), ev AS (
          INSERT INTO public.account_event (actor, event_type, revision, recorded)
          SELECT actor, 'ProfileChanged', revision, @now FROM updated
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT actor, 'profile', 'updated', @now FROM updated
        )
        SELECT version
        FROM updated
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1')
          WHERE EXISTS (SELECT 1 FROM outbox_rows)
        ) _notify ON true
        """;

    internal const string SecurityOverviewSql = """
        SELECT u."Id",
          u."PasswordHash" IS NOT NULL AS has_pw,
          u."TwoFactorEnabled",
          EXISTS(SELECT 1 FROM public.identity_feature_switches WHERE name = 'mfa_enrollment_available' AND enabled) AS mfa_avail,
          EXISTS(SELECT 1 FROM public.identity_feature_switches WHERE name = 'passkeys' AND enabled) AS passkeys_on,
          (SELECT count(*)::int FROM public.account_recovery_code r WHERE r.actor = u."Id" AND r.consumed_at_utc IS NULL) AS rc_cnt,
          COALESCE((
            SELECT json_agg(json_build_object(
              'id', f.id, 'method', f.method, 'label', f.label, 'enrolledAtUtc', f.enrolled_at_utc
            ) ORDER BY f.enrolled_at_utc DESC)
            FROM public.account_factor f
            WHERE f.actor = u."Id" AND f.state = 'active'
          ), '[]'::json)::text AS factors_json,
          COALESCE((
            SELECT json_agg(json_build_object(
              'id', c.id, 'kind', c.kind, 'original', c.original, 'state', c.state, 'verifiedAt', c.verified_at
            ) ORDER BY c.kind, c.verified_at DESC)
            FROM public.account_contact c
            WHERE c.actor = u."Id" AND c.purpose = 'login' AND c.state = 'verified'
          ), '[]'::json)::text AS contacts_json,
          COALESCE((
            SELECT json_agg(json_build_object(
              'id', a.id, 'method', a.method, 'outcome', a.outcome, 'recorded', a.recorded
            ))
            FROM (
              SELECT a.id, a.method, a.outcome, a.recorded
              FROM public.account_audit a
              WHERE a.actor = u."Id"
                AND (@cursor_time IS NULL OR (a.recorded, a.id) < (@cursor_time, @cursor_id))
              ORDER BY a.recorded DESC, a.id DESC
              LIMIT @alert_limit
            ) a
          ), '[]'::json)::text AS alerts_json
        FROM public."AspNetUsers" u
        WHERE u."Id" = @actor AND u."Status" = 'active'
        LIMIT 1
        """;

    public async Task<ErrorOr<PersonalDetailsSnapshot>> GetPersonalDetailsAsync(Guid accountId, CancellationToken ct)
    {
        try
        {
            await using var cmd = database.CreateCommand(PersonalDetailsSql);
            cmd.Parameters.AddWithValue("actor", accountId);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
            {
                return Errors.Account.Invalid;
            }

            var contactsJson = reader.GetString(7);
            var rawContacts = JsonSerializer.Deserialize(contactsJson, PortalStoreJsonContext.Default.ContactRowDtoArray) ?? [];
            var contacts = rawContacts
                .Select(c => new ContactSummary(c.Id, c.Kind, c.Original, ContactMasker.Mask(c.Kind, c.Original), c.State, c.VerifiedAt))
                .ToArray();
            return new PersonalDetailsSnapshot(
                reader.GetGuid(0),
                reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3),
                reader.GetString(4),
                reader.GetInt64(5),
                reader.GetInt64(6),
                contacts);
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<long>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(command);
        var displayName = command.DisplayName?.Trim() ?? string.Empty;
        var given = string.IsNullOrWhiteSpace(command.GivenName) ? null : command.GivenName.Trim();
        var family = string.IsNullOrWhiteSpace(command.FamilyName) ? null : command.FamilyName.Trim();
        if (displayName.Length is < 1 or > 200 || (given is { Length: > 100 }) || (family is { Length: > 100 }))
        {
            return Errors.Portal.InvalidProfile;
        }

        if (!localizer.IsSupported(command.Language))
        {
            return Errors.Portal.UnsupportedLocale;
        }

        var canonicalLocale = localizer.Negotiate(command.Language, null, null);
        try
        {
            await using var cmd = database.CreateCommand(UpdateProfileSql);
            cmd.Parameters.AddWithValue("actor", command.AccountId);
            cmd.Parameters.AddWithValue("display_name", displayName);
            cmd.Parameters.AddWithValue("given_name", NpgsqlDbType.Varchar, (object?)given ?? DBNull.Value);
            cmd.Parameters.AddWithValue("family_name", NpgsqlDbType.Varchar, (object?)family ?? DBNull.Value);
            cmd.Parameters.AddWithValue("language", canonicalLocale);
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            var scalar = await cmd.ExecuteScalarAsync(ct);
            return scalar is long version ? version : Errors.Account.Invalid;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<SecurityOverviewSnapshot>> GetSecurityOverviewAsync(
        Guid accountId,
        DateTimeOffset? beforeRecordedUtc,
        Guid? beforeId,
        CancellationToken ct)
    {
        var pageSize = Math.Clamp(portalOptions.Value.AlertsPageSize, 1, 50);
        try
        {
            await using var cmd = database.CreateCommand(SecurityOverviewSql);
            cmd.Parameters.AddWithValue("actor", accountId);
            cmd.Parameters.AddWithValue("cursor_time", NpgsqlDbType.TimestampTz, (object?)beforeRecordedUtc ?? DBNull.Value);
            cmd.Parameters.AddWithValue("cursor_id", NpgsqlDbType.Uuid, (object?)beforeId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("alert_limit", pageSize + 1);

            await using var reader = await cmd.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
            {
                return Errors.Account.Invalid;
            }

            return MapSecurityOverview(reader, pageSize);
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<long>> RemoveSignInMethodAsync(RemoveMethodCommand command, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(command);
        var kind = command.MethodKind?.Trim().ToLowerInvariant() ?? string.Empty;
        if (kind is not ("password" or "email" or "phone"))
        {
            return Errors.Portal.InvalidProfile;
        }

        try
        {
            var newRev = await credentials.RemoveSignInMethodAsync(command with { MethodKind = kind }, clock.GetUtcNow(), ct);
            return newRev.HasValue ? newRev.Value : Errors.Portal.LastSignInMethod;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    private static SecurityOverviewSnapshot MapSecurityOverview(NpgsqlDataReader reader, int pageSize)
    {
        var hasPw = reader.GetBoolean(1);
        var factors = (JsonSerializer.Deserialize(reader.GetString(6), PortalStoreJsonContext.Default.FactorRowDtoArray) ?? [])
            .Select(f => new FactorSummary(f.Id, f.Method, f.Label, f.EnrolledAtUtc))
            .ToArray();
        var contacts = (JsonSerializer.Deserialize(reader.GetString(7), PortalStoreJsonContext.Default.ContactRowDtoArray) ?? [])
            .Select(c => new ContactSummary(c.Id, c.Kind, c.Original, ContactMasker.Mask(c.Kind, c.Original), c.State, c.VerifiedAt))
            .ToArray();
        var rawAlerts = JsonSerializer.Deserialize(reader.GetString(8), PortalStoreJsonContext.Default.AlertRowDtoArray) ?? [];
        var hasMore = rawAlerts.Length > pageSize;
        var alerts = rawAlerts
            .Take(pageSize)
            .Select(a => new SecurityAlertItem(a.Id, a.Method, a.Outcome, a.Recorded))
            .ToArray();
        var nextTime = hasMore && alerts.Length > 0 ? alerts[^1].RecordedAtUtc : (DateTimeOffset?)null;
        var nextId = hasMore && alerts.Length > 0 ? alerts[^1].Id : (Guid?)null;
        var usableMethods = (hasPw ? 1 : 0) + contacts.Count(c => c.Kind == "phone");
        return new SecurityOverviewSnapshot(
            reader.GetGuid(0),
            hasPw,
            reader.GetBoolean(2),
            reader.GetBoolean(3),
            reader.GetBoolean(4),
            reader.GetInt32(5),
            usableMethods,
            factors,
            contacts,
            alerts,
            nextTime,
            nextId);
    }
}
