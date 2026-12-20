using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations;

internal static class RegistrationOwnershipOperations
{
    // Deployment role only. Admin and host runtime roles have no updates on these columns.
    internal static async Task<int> AdoptAsync(IdentityDbContext db, string[] args)
    {
        if (args.Length != 2 || string.IsNullOrWhiteSpace(args[1]) || args[1].Length > 128)
        {
            Console.Error.WriteLine("Usage: adopt-client <clientId>");
            return 2;
        }

        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(db);
        var now = TimeProvider.System.GetUtcNow();
        await using var transaction = await db.Database.BeginTransactionAsync();
        await db.Database.ExecuteSqlRawAsync("LOCK TABLE public.identity_client_registrations IN SHARE ROW EXCLUSIVE MODE");
        const string sql = """
            WITH adopted AS (
              UPDATE public.identity_client_registrations r
              SET management_authority='managed', active_revision=1, updated_by=@actor, updated_at_utc=@now
              FROM public."OpenIddictApplications" a
              WHERE r.client_id=@client_id AND r.management_authority='seed'
                AND a."Id"=r.application_id AND a."ClientId"=r.client_id
                AND a."ApplicationType"='web' AND r.platform='web'
                AND a."ClientType"='confidential' AND a."ClientType"=r.client_type
                AND a."DisplayName"=r.display_name
                AND a."RedirectUris"::jsonb=to_jsonb(r.redirect_uris)
                AND a."PostLogoutRedirectUris"::jsonb=to_jsonb(r.logout_uris)
                AND a."Requirements"::jsonb='["ft:pkce"]'::jsonb
                AND a."Permissions"::jsonb = to_jsonb(ARRAY[
                  'ept:authorization','ept:token','ept:end_session','gt:authorization_code','rst:code']
                  || ARRAY(SELECT 'scp:' || unnest(r.scopes)))
              RETURNING r.*
            )
            , revision AS (
              INSERT INTO public.identity_registration_revisions(client_id,revision,snapshot,recorded_by,recorded_at)
              SELECT client_id,active_revision,to_jsonb(adopted),@actor,@now FROM adopted RETURNING client_id,revision
            )
            INSERT INTO public.identity_registration_activations(client_id,revision,activated_at,activated_by,evidence_ref)
            SELECT client_id,revision,@now,@actor,'adopted reviewed existing registration' FROM revision
            """;
        var changed = await db.Database.ExecuteSqlRawAsync(sql,
            new NpgsqlParameter("client_id", args[1]),
            new NpgsqlParameter("actor", actor),
            new NpgsqlParameter("now", now));
        if (changed != 1)
        {
            Console.Error.WriteLine("Client cannot be adopted. Review ownership, client type and registry drift.");
            return 1;
        }

        await transaction.CommitAsync();
        Console.WriteLine("Existing client registry adopted at revision 1.");
        return 0;
    }
}
