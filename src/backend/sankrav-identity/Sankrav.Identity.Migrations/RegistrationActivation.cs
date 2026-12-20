using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations;

internal static class RegistrationActivation
{
    internal static async Task<int> ActivateAsync(IdentityDbContext db, string[] args)
    {
        if (args.Length != 4 || !long.TryParse(args[2], out var revision) || revision < 1
            || args[3].Length is < 4 or > 120 || args[3].Any(char.IsControl)
            || args[3].Contains('@') || args[3].Contains("://", StringComparison.Ordinal))
        {
            Console.Error.WriteLine("Usage: activate-client-revision <client-id> <revision> <controlled test evidence ref>");
            return 2;
        }
        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(db);
        var now = TimeProvider.System.GetUtcNow();
        const string sql = """
            WITH eligible AS (
              SELECT client_id,active_revision FROM public.identity_client_registrations
              WHERE client_id=@id AND management_authority='managed' AND active_revision=@revision AND disabled
              FOR UPDATE
            ), activated AS (
              INSERT INTO public.identity_registration_activations(client_id,revision,activated_at,activated_by,evidence_ref)
              SELECT client_id,active_revision,@now,@actor,@evidence FROM eligible
              ON CONFLICT DO NOTHING RETURNING client_id
            ), released AS (
              UPDATE public.identity_client_registrations r SET disabled=false,service_retained_during_publication=false,
                updated_by=@actor,updated_at_utc=@now
              FROM activated a WHERE r.client_id=a.client_id RETURNING r.client_id
            )
            SELECT EXISTS(SELECT 1 FROM released CROSS JOIN LATERAL pg_notify('identity_client_registry_changed',client_id))
            """;
        await using var connection = new NpgsqlConnection(db.Database.GetConnectionString());
        await connection.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, connection);
        cmd.Parameters.AddWithValue("id", args[1]);
        cmd.Parameters.AddWithValue("revision", revision);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("actor", actor);
        cmd.Parameters.AddWithValue("evidence", args[3]);
        if (await cmd.ExecuteScalarAsync() is not true)
        {
            Console.Error.WriteLine("Managed revision was not eligible for activation.");
            return 1;
        }
        Console.WriteLine("Activation recorded. Independent emergency holds remain effective.");
        return 0;
    }
}
