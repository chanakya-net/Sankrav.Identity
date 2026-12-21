using Npgsql;

namespace Sankrav.Identity.Integration.Tests;

// The delivery tests need two independently controlled receivers for a single product.
// Recreate the retired native registration only in these fixtures.
internal static class SecondaryLogoutRegistration
{
    internal static async Task AddAsync(ProvisionedDatabase db)
    {
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            WITH app AS (
                INSERT INTO "OpenIddictApplications" ("Id","ClientId","ClientType","ApplicationType")
                VALUES (gen_random_uuid()::text,'retail-android-local','public','native')
                RETURNING "Id", "ClientId"
            )
            INSERT INTO identity_client_registrations
              (application_id,client_id,product,platform,environment,client_type,display_name,redirect_uris,
               logout_uris,scopes,key_references,owner,disabled,updated_by,updated_at_utc)
            SELECT app."Id",app."ClientId",'retail','android','local','public','Secondary client',
                   ARRAY['https://retail.sankrav.test/android'],ARRAY['https://retail.sankrav.test/logout'],
                   ARRAY['openid'],ARRAY[]::text[],'fixture',false,'fixture',now()
            FROM app
            """;
        await command.ExecuteNonQueryAsync();
    }
}
