using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Migrations;

internal static class RegistrationPublisher
{
    internal static async Task<int> PublishAsync(IdentityDbContext db, string[] args)
    {
        if (args.Length != 3 || !Guid.TryParse(args[1], out var id) || args[2].Length != 64)
        {
            Console.Error.WriteLine("Usage: publish-client-draft <approved-draft-id> <externally-verified-candidate-sha256>");
            return 2;
        }

        // The deployment owner supplies a digest only after checking ownership, destination
        // reachability, credentials and receiver behavior in the target environment.
        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(db);
        var now = TimeProvider.System.GetUtcNow();
        await using var transaction = await db.Database.BeginTransactionAsync();
        var connection = (NpgsqlConnection)db.Database.GetDbConnection();
        await using var authority = connection.CreateCommand();
        authority.Transaction = (NpgsqlTransaction)transaction.GetDbTransaction();
        authority.CommandText = LockApprovalActorsSql;
        authority.Parameters.AddWithValue(id);
        if (await authority.ExecuteScalarAsync() is not long count || count != 2)
        {
            Console.Error.WriteLine("Draft proposer or approver authority changed. Resubmit the draft.");
            return 1;
        }

        await db.Database.ExecuteSqlRawAsync("LOCK TABLE public.identity_client_registrations IN SHARE ROW EXCLUSIVE MODE");
        await using var draft = connection.CreateCommand();
        draft.Transaction = (NpgsqlTransaction)transaction.GetDbTransaction();
        draft.CommandText = ApprovedDraftSql;
        draft.Parameters.AddWithValue(id);
        draft.Parameters.AddWithValue(now.AddHours(-24));
        draft.Parameters.AddWithValue(args[2].ToUpperInvariant());
        string json;
        long baseRevision;
        await using (var reader = await draft.ExecuteReaderAsync())
        {
            if (!await reader.ReadAsync())
            {
                Console.Error.WriteLine("No current approved draft is available.");
                return 1;
            }
            json = reader.GetString(0);
            baseRevision = reader.GetInt64(1);
        }

        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
        if (!string.Equals(args[2], digest, StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("External verification digest does not match the immutable candidate.");
            return 1;
        }

        var candidate = JsonSerializer.Deserialize<ClientRegistrationSpec>(json);
        if (candidate is null)
        {
            return 1;
        }
        var registration = ClientRegistration.Create(candidate with { Disabled = true, UpdatedBy = actor }, now);
        if (registration.IsError || !registration.Value.IsConfidential || registration.Value.Platform != "web")
        {
            return 1;
        }

        if (await WriteAsync(connection, registration.Value, baseRevision, id, now) != 1)
        {
            Console.Error.WriteLine("Publication blocked by registry drift, an incompatible revision or client identity.");
            return 1;
        }

        await transaction.CommitAsync();
        Console.WriteLine("Published disabled. Verify controlled product access before an independent release.");
        return 0;
    }

    private const string ApprovedDraftSql = """
            SELECT candidate::text,base_revision FROM public.identity_registration_drafts d
            JOIN public.identity_registration_verifications v ON v.draft_id=d.id
            WHERE d.id=$1 AND approved_at > $2 AND published_at IS NULL AND v.verified_at>$2
                AND v.candidate_digest=$3 AND approver IS NOT NULL AND approver<>proposer FOR UPDATE OF d
            """;

    private const string LockApprovalActorsSql = """
        SELECT count(*) FROM (
          SELECT o.id FROM admin.operator_account o
          JOIN public.identity_registration_drafts d ON d.id=$1
          WHERE d.proposer<>d.approver AND o.state='active'
            AND ('*'=ANY(o.product_scopes) OR d.product=ANY(o.product_scopes))
            AND ((o.id=d.proposer AND o.version=d.proposer_version AND 'applications.manage'=ANY(o.grants))
              OR (o.id=d.approver AND o.version=d.approver_version AND 'applications.approve'=ANY(o.grants)))
          ORDER BY o.id FOR SHARE OF o
        ) actors
        """;

    private const string PublicationSql = """
            WITH eligible AS (
              SELECT 1 WHERE (
              (@base=0 AND NOT EXISTS (
                SELECT 1 FROM public.identity_client_registrations WHERE client_id=@client OR application_id=@app))
              OR EXISTS (
                SELECT 1 FROM public.identity_client_registrations WHERE client_id=@client AND application_id=@app
                  AND management_authority='managed' AND active_revision=@base
                  AND product=@product AND platform='web' AND environment=@env AND client_type='confidential'))
              AND NOT EXISTS (
                SELECT 1 FROM public.identity_client_registrations WHERE product=@product AND environment=@env
                  AND client_id<>@client AND event_endpoint_uri IS NOT NULL AND event_endpoint_uri<>@event)
            ), app AS (
              INSERT INTO public."OpenIddictApplications"
                ("Id","ClientId","ApplicationType","ClientType","ConsentType","DisplayName",
                 "Permissions","RedirectUris","PostLogoutRedirectUris","Requirements")
              SELECT @app,@client,'web','confidential','implicit',@name,@permissions,@redirect_json,@logout_json,'["ft:pkce"]'
              FROM eligible
              ON CONFLICT ("ClientId") DO UPDATE SET
                "DisplayName"=excluded."DisplayName", "Permissions"=excluded."Permissions",
                "RedirectUris"=excluded."RedirectUris","PostLogoutRedirectUris"=excluded."PostLogoutRedirectUris"
              WHERE "OpenIddictApplications"."Id"=@app AND "OpenIddictApplications"."ClientType"='confidential'
                AND "OpenIddictApplications"."ApplicationType"='web'
              RETURNING "Id"
            ), reg AS (
              INSERT INTO public.identity_client_registrations
                (application_id,client_id,product,platform,environment,client_type,display_name,
                 redirect_uris,logout_uris,backchannel_logout_uri,event_endpoint_uri,scopes,key_references,
                 owner,disabled,shared_device_default,updated_by,updated_at_utc,management_authority,active_revision)
              SELECT "Id",@client,@product,'web',@env,'confidential',@name,
                @redirects,@logouts,@backchannel,@event,@scopes,@keys,@owner,true,@shared,@actor,@now,'managed',@base+1
              FROM app
              ON CONFLICT (client_id) DO UPDATE SET
                display_name=excluded.display_name, redirect_uris=excluded.redirect_uris, logout_uris=excluded.logout_uris,
                backchannel_logout_uri=excluded.backchannel_logout_uri,event_endpoint_uri=excluded.event_endpoint_uri,
                scopes=excluded.scopes,key_references=excluded.key_references,owner=excluded.owner,disabled=true,
                service_retained_during_publication=identity_client_registrations.service_retained_during_publication
                  OR (NOT identity_client_registrations.disabled AND EXISTS (
                    SELECT 1 FROM public.identity_registration_activations a
                    WHERE a.client_id=@client AND a.revision=@base)),
                shared_device_default=excluded.shared_device_default,updated_by=excluded.updated_by,
                updated_at_utc=excluded.updated_at_utc,active_revision=excluded.active_revision
              RETURNING *
            ), invalidated AS (
              UPDATE public."OpenIddictTokens" t SET "Status"='revoked'
              FROM reg WHERE t."ApplicationId"=reg.application_id AND t."Status"='valid'
            ), revision AS (
              INSERT INTO public.identity_registration_revisions(client_id,revision,snapshot,recorded_by,recorded_at)
              SELECT client_id,active_revision,to_jsonb(reg),@actor,@now FROM reg RETURNING client_id
            )
            UPDATE public.identity_registration_drafts SET published_at=@now
            FROM revision WHERE id=@draft
            """;

    private static async Task<int> WriteAsync(
        NpgsqlConnection connection, ClientRegistration client, long baseRevision, Guid draftId, DateTimeOffset now)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = PublicationSql;
        cmd.Parameters.AddWithValue("app", client.ApplicationId);
        cmd.Parameters.AddWithValue("client", client.ClientId);
        cmd.Parameters.AddWithValue("base", baseRevision);
        cmd.Parameters.AddWithValue("product", client.Product);
        cmd.Parameters.AddWithValue("env", client.Environment);
        cmd.Parameters.AddWithValue("name", client.DisplayName);
        cmd.Parameters.AddWithValue("permissions", ClientRegistrySeeder.BuildPermissionsJson(client.Scopes));
        cmd.Parameters.AddWithValue("redirect_json", JsonSerializer.Serialize(client.RedirectUris));
        cmd.Parameters.AddWithValue("logout_json", JsonSerializer.Serialize(client.LogoutUris));
        cmd.Parameters.AddWithValue("redirects", client.RedirectUris);
        cmd.Parameters.AddWithValue("logouts", client.LogoutUris);
        cmd.Parameters.AddWithValue("backchannel", client.BackchannelLogoutUri ?? string.Empty);
        cmd.Parameters.AddWithValue("event", client.EventEndpointUri ?? string.Empty);
        cmd.Parameters.AddWithValue("scopes", client.Scopes);
        cmd.Parameters.AddWithValue("keys", client.KeyReferences);
        cmd.Parameters.AddWithValue("owner", client.Owner);
        cmd.Parameters.AddWithValue("actor", client.UpdatedBy);
        cmd.Parameters.AddWithValue("shared", client.SharedDeviceDefault);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("draft", draftId);
        if (await cmd.ExecuteNonQueryAsync() != 1)
        {
            return 0;
        }
        cmd.Parameters.Clear();
        cmd.CommandText = "SELECT pg_notify('identity_client_registry_changed', '*')";
        await cmd.ExecuteNonQueryAsync();
        return 1;
    }
}
