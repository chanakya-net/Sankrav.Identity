using System.Text.Json;
using System.Text.Json.Serialization;
using ErrorOr;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Seed;

public sealed record ClientDefinitionRow(
    string ApplicationId,
    string ClientId,
    string Product,
    string Platform,
    string Environment,
    string ClientType,
    string DisplayName,
    string[] RedirectUris,
    string[] LogoutUris,
    string? BackchannelLogoutUri,
    string? EventEndpointUri,
    string[] Scopes,
    string[] KeyReferences,
    string Owner,
    bool Disabled,
    bool SharedDeviceDefault = false,
    int InvitationDays = 1);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(ClientDefinitionRow[]))]
[JsonSerializable(typeof(string[]))]
internal sealed partial class ClientSeedJsonContext : JsonSerializerContext;

public sealed class ClientRegistrySeeder(IdentityDbContext dbContext, TimeProvider clock)
{
    public const string RegistryChangedChannel = "identity_client_registry_changed";

    private const string BatchUpsertSql = """
        SELECT 1 FROM identity_registry_generation WHERE singleton FOR UPDATE;
        LOCK TABLE public.identity_client_registrations IN SHARE ROW EXCLUSIVE MODE;
        INSERT INTO public.identity_signal_budget(product,slot)
        SELECT product,(SELECT coalesce(max(slot),0) FROM public.identity_signal_budget) + row_number() OVER (ORDER BY product)
        FROM (SELECT DISTINCT unnest(@products::text[]) AS product) p
        WHERE NOT EXISTS (SELECT FROM public.identity_signal_budget b WHERE b.product=p.product);
        WITH payload AS (
          SELECT * FROM unnest(
            @app_ids::text[],
            @app_types::text[],
            @client_ids::text[],
            @client_types::text[],
            @display_names::text[],
            @permissions::text[],
            @post_logout_json::text[],
            @redirect_json::text[],
            @requirements::text[],
            @products::text[],
            @platforms::text[],
            @environments::text[],
            @redirect_arrays::jsonb[],
            @logout_arrays::jsonb[],
            @backchannel_uris::text[],
            @event_uris::text[],
            @scope_arrays::jsonb[],
            @key_ref_arrays::jsonb[],
            @owners::text[],
            @disabled_flags::boolean[],
            @shared_device_flags::boolean[],
            @invitation_days::integer[]
          ) AS p(
            app_id, app_type, client_id, client_type, display_name, permissions, post_logout_json,
            redirect_json, requirements, product, platform, environment, redirect_arrays, logout_arrays,
            backchannel_uri, event_uri, scope_arrays, key_ref_arrays, owner, disabled, shared_device_default, invitation_days
          )
        ), seed_payload AS (
          SELECT p.* FROM payload p
          WHERE NOT EXISTS (
            SELECT 1 FROM public.identity_client_registrations r
            WHERE r.client_id = p.client_id AND r.management_authority = 'managed'
          )
        ), upsert_apps AS (
          INSERT INTO public."OpenIddictApplications"
            ("Id", "ApplicationType", "ClientId", "ClientType", "ConsentType", "DisplayName",
             "Permissions", "PostLogoutRedirectUris", "RedirectUris", "Requirements")
          SELECT
            app_id, app_type, client_id, client_type, 'implicit', display_name,
            permissions, post_logout_json, redirect_json, requirements
          FROM seed_payload
          ON CONFLICT ("ClientId") DO UPDATE
          SET "ApplicationType" = EXCLUDED."ApplicationType",
              "ClientType" = EXCLUDED."ClientType",
              "DisplayName" = EXCLUDED."DisplayName",
              "Permissions" = EXCLUDED."Permissions",
              "PostLogoutRedirectUris" = EXCLUDED."PostLogoutRedirectUris",
              "RedirectUris" = EXCLUDED."RedirectUris",
              "Requirements" = EXCLUDED."Requirements"
          RETURNING "Id", "ClientId"
        ), upsert_ext AS (
          INSERT INTO public.identity_client_registrations
            (application_id, client_id, product, platform, environment, client_type, display_name,
             redirect_uris, logout_uris, backchannel_logout_uri, event_endpoint_uri, scopes,
             key_references, owner, disabled, shared_device_default, invitation_days, updated_by, updated_at_utc)
          SELECT
            ua."Id", p.client_id, p.product, p.platform, p.environment, p.client_type, p.display_name,
            ARRAY(SELECT jsonb_array_elements_text(p.redirect_arrays)),
            ARRAY(SELECT jsonb_array_elements_text(p.logout_arrays)),
            p.backchannel_uri, p.event_uri,
            ARRAY(SELECT jsonb_array_elements_text(p.scope_arrays)),
            ARRAY(SELECT jsonb_array_elements_text(p.key_ref_arrays)),
            p.owner, p.disabled, p.shared_device_default, p.invitation_days, @actor, @now
          FROM seed_payload p
          JOIN upsert_apps ua ON ua."ClientId" = p.client_id
          ON CONFLICT (client_id) DO UPDATE
          SET product = EXCLUDED.product,
              platform = EXCLUDED.platform,
              environment = EXCLUDED.environment,
              client_type = EXCLUDED.client_type,
              display_name = EXCLUDED.display_name,
              redirect_uris = EXCLUDED.redirect_uris,
              logout_uris = EXCLUDED.logout_uris,
              backchannel_logout_uri = EXCLUDED.backchannel_logout_uri,
              event_endpoint_uri = EXCLUDED.event_endpoint_uri,
              scopes = EXCLUDED.scopes,
              key_references = EXCLUDED.key_references,
              owner = EXCLUDED.owner,
              disabled = public.identity_client_registrations.disabled OR EXCLUDED.disabled,
              shared_device_default = EXCLUDED.shared_device_default,
              updated_by = EXCLUDED.updated_by,
              updated_at_utc = EXCLUDED.updated_at_utc
          WHERE public.identity_client_registrations.product IS DISTINCT FROM EXCLUDED.product
             OR public.identity_client_registrations.platform IS DISTINCT FROM EXCLUDED.platform
             OR public.identity_client_registrations.environment IS DISTINCT FROM EXCLUDED.environment
             OR public.identity_client_registrations.client_type IS DISTINCT FROM EXCLUDED.client_type
             OR public.identity_client_registrations.display_name IS DISTINCT FROM EXCLUDED.display_name
             OR public.identity_client_registrations.redirect_uris IS DISTINCT FROM EXCLUDED.redirect_uris
             OR public.identity_client_registrations.logout_uris IS DISTINCT FROM EXCLUDED.logout_uris
             OR public.identity_client_registrations.backchannel_logout_uri IS DISTINCT FROM EXCLUDED.backchannel_logout_uri
             OR public.identity_client_registrations.event_endpoint_uri IS DISTINCT FROM EXCLUDED.event_endpoint_uri
             OR public.identity_client_registrations.scopes IS DISTINCT FROM EXCLUDED.scopes
             OR public.identity_client_registrations.key_references IS DISTINCT FROM EXCLUDED.key_references
             OR public.identity_client_registrations.owner IS DISTINCT FROM EXCLUDED.owner
             OR public.identity_client_registrations.shared_device_default IS DISTINCT FROM EXCLUDED.shared_device_default
             OR public.identity_client_registrations.disabled
                IS DISTINCT FROM (public.identity_client_registrations.disabled OR EXCLUDED.disabled)
        ), deactivate_removed AS (
          UPDATE public.identity_client_registrations
          SET disabled = true,
              updated_by = @actor,
              updated_at_utc = @now
          WHERE environment = @env
            AND management_authority = 'seed'
            AND disabled = false
            AND NOT (client_id = ANY(@client_ids::text[]))
          RETURNING client_id
        )
        SELECT pg_notify('identity_client_registry_changed', '*');
        """;

    public static ErrorOr<IReadOnlyList<ClientRegistration>> ParseAndValidate(
        string json,
        string expectedEnvironment,
        string actor,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(expectedEnvironment);
        if (string.IsNullOrWhiteSpace(json))
        {
            return Errors.Oidc.ClientMetadataInvalid;
        }

        ClientDefinitionRow[]? rows;
        try
        {
            rows = JsonSerializer.Deserialize(json, ClientSeedJsonContext.Default.ClientDefinitionRowArray);
        }
        catch (JsonException)
        {
            return Errors.Oidc.ClientMetadataInvalid;
        }

        if (rows is null || rows.Length == 0)
        {
            return Errors.Oidc.ClientMetadataInvalid;
        }

        var normalizedEnv = expectedEnvironment.Trim().ToLowerInvariant();
        var seenClientIds = new HashSet<string>(StringComparer.Ordinal);
        var seenApplicationIds = new HashSet<string>(StringComparer.Ordinal);
        var seenTuples = new HashSet<string>(StringComparer.Ordinal);
        var validated = new List<ClientRegistration>(rows.Length);

        foreach (var row in rows)
        {
            var spec = new ClientRegistrationSpec(
                row.ApplicationId,
                row.ClientId,
                row.Product,
                row.Platform,
                row.Environment,
                row.ClientType,
                row.DisplayName,
                row.RedirectUris ?? [],
                row.LogoutUris ?? [],
                row.BackchannelLogoutUri,
                row.EventEndpointUri,
                row.Scopes ?? [],
                row.KeyReferences ?? [],
                row.Owner,
                row.Disabled,
                actor,
                row.SharedDeviceDefault);
            var created = ClientRegistration.Create(spec, nowUtc, row.InvitationDays);
            if (created.IsError)
            {
                return created.Errors;
            }

            var item = created.Value;
            if (!string.Equals(item.Environment, normalizedEnv, StringComparison.Ordinal)
                || !seenClientIds.Add(item.ClientId)
                || !seenApplicationIds.Add(item.ApplicationId)
                || !seenTuples.Add($"{item.Product}:{item.Platform}:{item.Environment}"))
            {
                return Errors.Oidc.ClientMetadataInvalid;
            }

            validated.Add(item);
        }

        return validated;
    }

    public async Task<ErrorOr<int>> SeedEnvironmentAsync(
        string environmentName,
        string actor,
        CancellationToken cancellationToken,
        string? filePathOverride = null)
    {
        var path = ResolveSeedFilePath(environmentName, filePathOverride);
        var json = await File.ReadAllTextAsync(path, cancellationToken);
        var now = clock.GetUtcNow();
        var validated = ParseAndValidate(json, environmentName, actor, now);
        if (validated.IsError)
        {
            return validated.Errors;
        }

        await ApplyBatchAsync(validated.Value, actor, now, cancellationToken);
        return validated.Value.Count;
    }

    public async Task ApplyBatchAsync(
        IReadOnlyList<ClientRegistration> clients,
        string actor,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(clients);
        if (clients.Count == 0)
        {
            return;
        }

        var count = clients.Count;
        var parameters = BuildParameters(clients, actor, nowUtc, count);
        await using var transaction = await dbContext.Database.BeginTransactionAsync(cancellationToken);
        // Serialize seed updates and authority transfers, including rows not yet present.
        await dbContext.Database.ExecuteSqlRawAsync(BatchUpsertSql, parameters, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    public static string ResolveSeedFilePath(string environmentName, string? overridePath = null)
    {
        ArgumentNullException.ThrowIfNull(environmentName);
        if (!string.IsNullOrWhiteSpace(overridePath) && File.Exists(overridePath))
        {
            return overridePath;
        }

        var env = environmentName.Trim().ToLowerInvariant() switch
        {
            "development" or "testing" or "local" => "local",
            "test" or "staging" => "test",
            "production" or "prod" => "production",
            var other => other,
        };

        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Seed", "Clients", $"{env}.json"),
            Path.Combine(
                Directory.GetCurrentDirectory(),
                "src/backend/sankrav-identity/Sankrav.Identity.Migrations/Seed/Clients",
                $"{env}.json"),
        };

        foreach (var path in candidates)
        {
            if (File.Exists(path))
            {
                return path;
            }
        }

        throw new FileNotFoundException($"Could not locate client registry seed file for environment '{env}'.");
    }

    private static object[] BuildParameters(
        IReadOnlyList<ClientRegistration> clients,
        string actor,
        DateTimeOffset nowUtc,
        int count)
    {
        _ = count;
        var redirectJson = clients
            .Select(c => JsonSerializer.Serialize(c.RedirectUris, ClientSeedJsonContext.Default.StringArray))
            .ToArray();
        var logoutJson = clients
            .Select(c => JsonSerializer.Serialize(c.LogoutUris, ClientSeedJsonContext.Default.StringArray))
            .ToArray();
        return
        [
            Arr("app_ids", NpgsqlDbType.Text, clients.Select(c => c.ApplicationId).ToArray()),
            Arr("app_types", NpgsqlDbType.Text, clients.Select(c => c.Platform == "web" ? "web" : "native").ToArray()),
            Arr("client_ids", NpgsqlDbType.Text, clients.Select(c => c.ClientId).ToArray()),
            Arr("client_types", NpgsqlDbType.Text, clients.Select(c => c.ClientType).ToArray()),
            Arr("display_names", NpgsqlDbType.Text, clients.Select(c => c.DisplayName).ToArray()),
            Arr("permissions", NpgsqlDbType.Text, clients.Select(c => BuildPermissionsJson(c.Scopes)).ToArray()),
            Arr("post_logout_json", NpgsqlDbType.Text, logoutJson),
            Arr("redirect_json", NpgsqlDbType.Text, redirectJson),
            Arr("requirements", NpgsqlDbType.Text, clients.Select(_ => "[\"ft:pkce\"]").ToArray()),
            Arr("products", NpgsqlDbType.Text, clients.Select(c => c.Product).ToArray()),
            Arr("platforms", NpgsqlDbType.Text, clients.Select(c => c.Platform).ToArray()),
            Arr("environments", NpgsqlDbType.Text, clients.Select(c => c.Environment).ToArray()),
            Arr("redirect_arrays", NpgsqlDbType.Jsonb, redirectJson),
            Arr("logout_arrays", NpgsqlDbType.Jsonb, logoutJson),
            Arr("backchannel_uris", NpgsqlDbType.Text, clients.Select(c => c.BackchannelLogoutUri).ToArray()),
            Arr("event_uris", NpgsqlDbType.Text, clients.Select(c => c.EventEndpointUri).ToArray()),
            Arr("scope_arrays", NpgsqlDbType.Jsonb, clients.Select(c => SerializeStringArray(c.Scopes)).ToArray()),
            Arr("key_ref_arrays", NpgsqlDbType.Jsonb, clients.Select(c => SerializeStringArray(c.KeyReferences)).ToArray()),
            Arr("owners", NpgsqlDbType.Text, clients.Select(c => c.Owner).ToArray()),
            Arr("disabled_flags", NpgsqlDbType.Boolean, clients.Select(c => c.Disabled).ToArray()),
            Arr("invitation_days", NpgsqlDbType.Integer, clients.Select(c => c.InvitationDays).ToArray()),
            Arr("shared_device_flags", NpgsqlDbType.Boolean, clients.Select(c => c.SharedDeviceDefault).ToArray()),
            new NpgsqlParameter("actor", actor),
            new NpgsqlParameter("now", nowUtc),
            new NpgsqlParameter("env", clients[0].Environment),
        ];
    }

    private static string SerializeStringArray(string[] values) =>
        JsonSerializer.Serialize(values, ClientSeedJsonContext.Default.StringArray);

    private static NpgsqlParameter Arr(string name, NpgsqlDbType elementType, object value) =>
        new(name, NpgsqlDbType.Array | elementType) { Value = value };

    internal static string BuildPermissionsJson(string[] scopes)
    {
        var items = new List<string>(5 + scopes.Length)
        {
            "ept:authorization",
            "ept:token",
            "ept:end_session",
            "gt:authorization_code",
            "rst:code",
        };
        foreach (var scope in scopes)
        {
            items.Add($"scp:{scope}");
        }

        return JsonSerializer.Serialize(items.ToArray(), ClientSeedJsonContext.Default.StringArray);
    }
}
