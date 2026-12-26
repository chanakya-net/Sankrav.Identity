using System.Text.Json;
using Npgsql;

namespace Sankrav.Identity.Publisher;

internal static class Activation
{
    private const string Switch = """
        WITH app AS (
          INSERT INTO "OpenIddictApplications"
            ("Id","ClientId","ApplicationType","ClientType","ConsentType","DisplayName",
             "Permissions","RedirectUris","PostLogoutRedirectUris","Requirements")
          VALUES (@app,@client,'web','confidential','implicit',@name,@permissions,@redirect_json,@logout_json,'["ft:pkce"]')
          ON CONFLICT ("ClientId") DO UPDATE SET
            "DisplayName"=excluded."DisplayName", "Permissions"=excluded."Permissions",
            "RedirectUris"=excluded."RedirectUris","PostLogoutRedirectUris"=excluded."PostLogoutRedirectUris"
          WHERE "OpenIddictApplications"."Id"=@app AND "OpenIddictApplications"."ClientType"='confidential'
            AND "OpenIddictApplications"."ApplicationType"='web'
          RETURNING "Id"
        ), reg AS (
          INSERT INTO identity_client_registrations
            (application_id,client_id,product,platform,environment,client_type,display_name,
             redirect_uris,logout_uris,backchannel_logout_uri,event_endpoint_uri,scopes,key_references,
             owner,disabled,shared_device_default,updated_by,updated_at_utc,management_authority,active_revision,invitation_days,
             admission_testing)
          SELECT "Id",@client,@product,'web',@env,'confidential',@name,
            @redirects,@logouts,@backchannel,@event,@scopes,@keys,@owner,false,@shared,@actor,now(),'managed',@base+1,@days,true
          FROM app
          ON CONFLICT (client_id) DO UPDATE SET
            display_name=excluded.display_name, redirect_uris=excluded.redirect_uris, logout_uris=excluded.logout_uris,
            backchannel_logout_uri=excluded.backchannel_logout_uri,event_endpoint_uri=excluded.event_endpoint_uri,
            scopes=excluded.scopes,key_references=excluded.key_references,owner=excluded.owner,admission_held=false,
            shared_device_default=excluded.shared_device_default,updated_by=excluded.updated_by,invitation_days=excluded.invitation_days,
            updated_at_utc=excluded.updated_at_utc,active_revision=excluded.active_revision
          WHERE identity_client_registrations.active_revision=@base AND NOT identity_client_registrations.disabled
          RETURNING *
        ), invalidated AS (
          UPDATE "OpenIddictTokens" t SET "Status"='revoked'
          FROM reg WHERE t."ApplicationId"=reg.application_id AND t."Status"='valid'
        ), revision AS (
          INSERT INTO identity_registration_revisions(client_id,revision,snapshot,recorded_by,recorded_at)
          SELECT client_id,active_revision,to_jsonb(reg),@actor,now() FROM reg RETURNING client_id,revision
        )
        INSERT INTO identity_registration_activations(client_id,revision,activated_at,activated_by,evidence_ref)
          SELECT client_id,revision,now(),@actor,@evidence FROM revision
        """;

    internal static async Task ApplyAsync(NpgsqlConnection db, Authorized request, string versions, CancellationToken ct)
    {
        var client = request.Candidate.Registration;
        await using var cmd = new NpgsqlCommand(Switch, db);
        cmd.Parameters.AddWithValue("app", client.ApplicationId);
        cmd.Parameters.AddWithValue("client", client.ClientId);
        cmd.Parameters.AddWithValue("base", request.Candidate.BaseRevision);
        cmd.Parameters.AddWithValue("product", client.Product);
        cmd.Parameters.AddWithValue("env", client.Environment);
        cmd.Parameters.AddWithValue("name", client.DisplayName);
        string[] permissions = ["ept:authorization", "ept:token", "ept:end_session", "gt:authorization_code", "rst:code",
            .. client.Scopes.Select(scope => "scp:" + scope)];
        cmd.Parameters.AddWithValue("permissions", JsonSerializer.Serialize(permissions));
        cmd.Parameters.AddWithValue("redirect_json", JsonSerializer.Serialize(client.RedirectUris));
        cmd.Parameters.AddWithValue("logout_json", JsonSerializer.Serialize(client.LogoutUris));
        cmd.Parameters.AddWithValue("redirects", client.RedirectUris.ToArray());
        cmd.Parameters.AddWithValue("logouts", client.LogoutUris.ToArray());
        cmd.Parameters.AddWithValue("backchannel", client.BackchannelLogoutUri!);
        cmd.Parameters.AddWithValue("event", client.EventEndpointUri!);
        cmd.Parameters.AddWithValue("scopes", client.Scopes.ToArray());
        cmd.Parameters.AddWithValue("keys", client.KeyReferences.ToArray());
        cmd.Parameters.AddWithValue("owner", client.Owner);
        cmd.Parameters.AddWithValue("actor", request.Job.Actor.ToString("D"));
        cmd.Parameters.AddWithValue("shared", client.SharedDeviceDefault);
        cmd.Parameters.AddWithValue("days", request.Candidate.InvitationDays);
        cmd.Parameters.AddWithValue("evidence", request.Digest);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            throw new Blocked("Registration changed. Request a new review.");
        }
        cmd.CommandText = ActivatePolicy;
        cmd.Parameters.AddWithValue("workload", request.Target.Workload);
        cmd.Parameters.AddWithValue("receiver", request.Target.ReceiverOrigin);
        cmd.Parameters.AddWithValue("approved", request.Target.ApprovedAddresses);
        cmd.Parameters.AddWithValue("invitations", request.Candidate.Invitations);
        cmd.Parameters.AddWithValue("confirmation", request.Candidate.EventConfirmation);
        cmd.Parameters.AddWithValue("enroll", request.Candidate.BoundEnrollment);
        cmd.Parameters.AddWithValue("fresh", request.Candidate.SignInAfterSetup);
        cmd.Parameters.AddWithValue("versions", versions);
        cmd.Parameters.AddWithValue("draft", request.Job.Draft);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private const string ActivatePolicy = """
        -- Serialize budget slot assignment with the seeder and other publishers in this transaction.
        UPDATE identity_registry_generation SET generation=generation+1 WHERE singleton;
        UPDATE identity_client_registrations SET event_endpoint_uri=@event,
          backchannel_logout_uri=@receiver || regexp_replace(backchannel_logout_uri,'^https://[^/]+',''),
          updated_at_utc=now(),updated_by=@actor
          WHERE product=@product AND client_id<>@client AND event_endpoint_uri IS DISTINCT FROM @event;
        UPDATE identity_client_capabilities SET approved_addresses=@approved,
          generation=(SELECT generation FROM identity_registry_generation)
          WHERE workload=@workload AND client_id<>@client AND approved_addresses IS DISTINCT FROM @approved;
        UPDATE identity_bindings b SET generation=(SELECT generation FROM identity_registry_generation),
          versions=b.versions || replacement.shared,acknowledged_at=NULL
          FROM (SELECT jsonb_object_agg(key,value) AS shared FROM jsonb_each_text(@versions::jsonb)
            WHERE key IN ('identity--event-delivery--'||@product,'identity--product-signal--'||@product,
              'identity--status-query--'||@product)) replacement
          WHERE b.workload=@workload AND b.client_id<>@client AND b.active AND
            (NOT b.versions @> replacement.shared OR EXISTS(
              SELECT FROM identity_products WHERE product=@product AND (event_endpoint<>@event OR event_confirmation<>@confirmation)));
        INSERT INTO identity_signal_budget(product,slot)
          SELECT @product, (SELECT coalesce(max(slot),0)+1 FROM identity_signal_budget)
          WHERE NOT EXISTS (SELECT FROM identity_signal_budget WHERE product=@product);
        INSERT INTO identity_products(product,event_confirmation,generation,owner,workload,event_endpoint)
          SELECT @product,@confirmation,generation,@owner,@workload,@event FROM identity_registry_generation
          ON CONFLICT(product) DO UPDATE SET event_confirmation=excluded.event_confirmation,
            generation=excluded.generation,event_endpoint=excluded.event_endpoint;
        INSERT INTO identity_client_capabilities(client_id,invitations,bound_enrollment,sign_in_after_setup,
          generation,approved_addresses,workload)
          SELECT @client,@invitations,@enroll,@fresh,generation,@approved,@workload FROM identity_registry_generation
          ON CONFLICT(client_id) DO UPDATE SET invitations=excluded.invitations,bound_enrollment=excluded.bound_enrollment,
            sign_in_after_setup=excluded.sign_in_after_setup,generation=excluded.generation,approved_addresses=excluded.approved_addresses;
        DELETE FROM identity_effective_credentials WHERE name='identity--product-invitation--'||@client AND NOT @invitations;
        INSERT INTO identity_effective_credentials(name,digest)
          SELECT key,value FROM jsonb_each_text(@versions::jsonb) ON CONFLICT(name) DO UPDATE SET digest=excluded.digest;
        DELETE FROM identity_bindings WHERE client_id=@client AND active;
        UPDATE identity_bindings SET active=true,generation=(SELECT generation FROM identity_registry_generation),
          acknowledged_at=NULL,smoke=NULL WHERE candidate_id=@draft;
        UPDATE identity_registration_drafts SET state='applying',generation=(SELECT generation FROM identity_registry_generation),
          failure=NULL WHERE id=@draft;
        UPDATE identity_application_setups SET closed=true,updated_at=now() WHERE draft_id=@draft;
        SELECT pg_notify('identity_client_registry_changed','*');
        """;
}
