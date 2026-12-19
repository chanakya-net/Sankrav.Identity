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
    bool Disabled);

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(ClientDefinitionRow[]))]
[JsonSerializable(typeof(string[]))]
internal sealed partial class ClientSeedJsonContext : JsonSerializerContext;

public sealed class ClientRegistrySeeder(IdentityDbContext dbContext, TimeProvider clock)
{
    public const string RegistryChangedChannel = "identity_client_registry_changed";

    private const string BatchUpsertSql = """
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
            @disabled_flags::boolean[]
          ) AS p(
            app_id, app_type, client_id, client_type, display_name, permissions, post_logout_json,
            redirect_json, requirements, product, platform, environment, redirect_arrays, logout_arrays,
            backchannel_uri, event_uri, scope_arrays, key_ref_arrays, owner, disabled
          )
        ), upsert_apps AS (
          INSERT INTO public."OpenIddictApplications"
            ("Id", "ApplicationType", "ClientId", "ClientType", "ConsentType", "DisplayName",
             "Permissions", "PostLogoutRedirectUris", "RedirectUris", "Requirements")
          SELECT
            app_id, app_type, client_id, client_type, 'implicit', display_name,
            permissions, post_logout_json, redirect_json, requirements
          FROM payload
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
             key_references, owner, disabled, updated_by, updated_at_utc)
          SELECT
            ua."Id", p.client_id, p.product, p.platform, p.environment, p.client_type, p.display_name,
            ARRAY(SELECT jsonb_array_elements_text(p.redirect_arrays)),
            ARRAY(SELECT jsonb_array_elements_text(p.logout_arrays)),
            p.backchannel_uri, p.event_uri,
            ARRAY(SELECT jsonb_array_elements_text(p.scope_arrays)),
            ARRAY(SELECT jsonb_array_elements_text(p.key_ref_arrays)),
            p.owner, p.disabled, @actor, @now
          FROM payload p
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
             OR public.identity_client_registrations.disabled
                IS DISTINCT FROM (public.identity_client_registrations.disabled OR EXCLUDED.disabled)
        ), deactivate_removed AS (
          UPDATE public.identity_client_registrations
          SET disabled = true,
              updated_by = @actor,
              updated_at_utc = @now
          WHERE environment = @env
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
                actor);
            var created = ClientRegistration.Create(spec, nowUtc);
            if (created.IsError)
            {
                return created.Errors;
            }

            var item = created.Value;
            if (!string.Equals(item.Environment, normalizedEnv, StringComparison.Ordinal)
                || !seenClientIds.Add(item.ClientId)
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
        await dbContext.Database.ExecuteSqlRawAsync(BatchUpsertSql, parameters, cancellationToken);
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
        var appIds = new string[count];
        var appTypes = new string[count];
        var clientIds = new string[count];
        var clientTypes = new string[count];
        var displayNames = new string[count];
        var permissions = new string[count];
        var postLogoutJson = new string[count];
        var redirectJson = new string[count];
        var requirements = new string[count];
        var products = new string[count];
        var platforms = new string[count];
        var environments = new string[count];
        var redirectArrays = new string[count];
        var logoutArrays = new string[count];
        var backchannelUris = new string?[count];
        var eventUris = new string?[count];
        var scopeArrays = new string[count];
        var keyRefArrays = new string[count];
        var owners = new string[count];
        var disabledFlags = new bool[count];

        for (var i = 0; i < count; i++)
        {
            var c = clients[i];
            appIds[i] = c.ApplicationId;
            appTypes[i] = string.Equals(c.Platform, "web", StringComparison.Ordinal) ? "web" : "native";
            clientIds[i] = c.ClientId;
            clientTypes[i] = c.ClientType;
            displayNames[i] = c.DisplayName;
            permissions[i] = BuildPermissionsJson(c.Scopes);
            postLogoutJson[i] = JsonSerializer.Serialize(c.LogoutUris, ClientSeedJsonContext.Default.StringArray);
            redirectJson[i] = JsonSerializer.Serialize(c.RedirectUris, ClientSeedJsonContext.Default.StringArray);
            requirements[i] = "[\"ft:pkce\"]";
            products[i] = c.Product;
            platforms[i] = c.Platform;
            environments[i] = c.Environment;
            redirectArrays[i] = redirectJson[i];
            logoutArrays[i] = postLogoutJson[i];
            backchannelUris[i] = c.BackchannelLogoutUri;
            eventUris[i] = c.EventEndpointUri;
            scopeArrays[i] = JsonSerializer.Serialize(c.Scopes, ClientSeedJsonContext.Default.StringArray);
            keyRefArrays[i] = JsonSerializer.Serialize(c.KeyReferences, ClientSeedJsonContext.Default.StringArray);
            owners[i] = c.Owner;
            disabledFlags[i] = c.Disabled;
        }

        return
        [
            new NpgsqlParameter("app_ids", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = appIds },
            new NpgsqlParameter("app_types", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = appTypes },
            new NpgsqlParameter("client_ids", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = clientIds },
            new NpgsqlParameter("client_types", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = clientTypes },
            new NpgsqlParameter("display_names", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = displayNames },
            new NpgsqlParameter("permissions", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = permissions },
            new NpgsqlParameter("post_logout_json", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = postLogoutJson },
            new NpgsqlParameter("redirect_json", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = redirectJson },
            new NpgsqlParameter("requirements", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = requirements },
            new NpgsqlParameter("products", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = products },
            new NpgsqlParameter("platforms", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = platforms },
            new NpgsqlParameter("environments", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = environments },
            new NpgsqlParameter("redirect_arrays", NpgsqlDbType.Array | NpgsqlDbType.Jsonb) { Value = redirectArrays },
            new NpgsqlParameter("logout_arrays", NpgsqlDbType.Array | NpgsqlDbType.Jsonb) { Value = logoutArrays },
            new NpgsqlParameter("backchannel_uris", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = backchannelUris },
            new NpgsqlParameter("event_uris", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = eventUris },
            new NpgsqlParameter("scope_arrays", NpgsqlDbType.Array | NpgsqlDbType.Jsonb) { Value = scopeArrays },
            new NpgsqlParameter("key_ref_arrays", NpgsqlDbType.Array | NpgsqlDbType.Jsonb) { Value = keyRefArrays },
            new NpgsqlParameter("owners", NpgsqlDbType.Array | NpgsqlDbType.Text) { Value = owners },
            new NpgsqlParameter("disabled_flags", NpgsqlDbType.Array | NpgsqlDbType.Boolean) { Value = disabledFlags },
            new NpgsqlParameter("actor", actor),
            new NpgsqlParameter("now", nowUtc),
            new NpgsqlParameter("env", clients[0].Environment),
        ];
    }

    private static string BuildPermissionsJson(string[] scopes)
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
