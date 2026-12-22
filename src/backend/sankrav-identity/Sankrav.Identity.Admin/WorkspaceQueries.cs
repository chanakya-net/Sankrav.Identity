using Npgsql;

namespace Sankrav.Identity.Admin;

internal static class WorkspaceQueries
{
    private const string Clients = """
        SELECT client_id,display_name,product || ' / ' || platform,
            CASE WHEN service_retained_during_publication THEN 'Published disabled / services retained'
                WHEN disabled THEN 'Disabled' WHEN admission_held THEN 'Admission held'
                WHEN admission_testing THEN 'Test sign-in only' ELSE 'Enabled' END,
            concat_ws(E'\n', 'Client ' || client_id, 'Owner ' || owner, environment || ' / ' || client_type,
                'Authority ' || management_authority, 'Published revision ' || active_revision,
                'Redirects ' || array_to_string(redirect_uris, ', '), 'Logout ' || array_to_string(logout_uris, ', '),
                'Back-channel ' || backchannel_logout_uri, 'Events ' || event_endpoint_uri, 'Scopes ' || array_to_string(scopes, ', ')),
            xmin::text,CASE WHEN $1 THEN ARRAY[
                CASE WHEN disabled AND NOT service_retained_during_publication THEN 'enable' ELSE 'disable' END,
                CASE WHEN admission_held THEN 'release' ELSE 'hold' END,'invitation-limit']
                ELSE ARRAY['invitation-limit'] END,
            invitation_days,
            ARRAY(SELECT concat(to_char(h.recorded AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI UTC'), ' · ', h.operator_name,
                ' · ', h.previous_days, ' → ', h.new_days, ' · ', h.reason)
                FROM admin.invitation_limit_history h WHERE h.client_id=r.client_id
                ORDER BY h.recorded DESC LIMIT 10)
        FROM identity_client_registrations r WHERE $1 OR product=ANY($2) ORDER BY product, client_id
        """;

    private const string Switches = """
        SELECT s.name,replace(s.name,'_',' '),s.updated_by, CASE WHEN s.enabled THEN 'On' ELSE 'Off' END,
            s.description || E'\nUpdated ' || s.updated_at_utc::text, coalesce(d.id::text,s.xmin::text),
            CASE WHEN s.name IN ('sms_delivery','event_delivery','mfa_enrollment_available','client_emergency_disable')
              THEN ARRAY[CASE WHEN s.enabled THEN 'disable' ELSE 'enable' END]
              WHEN s.name NOT IN ('passkeys','recovery_activation','closure_processing','mfa_customer_mandatory') THEN ARRAY[]::text[]
              WHEN d.id IS NULL THEN ARRAY[CASE WHEN s.enabled THEN 'request-off' ELSE 'request-on' END]
              WHEN d.proposer=$1 THEN ARRAY['cancel']
              WHEN d.base<>s.xmin::text OR d.created<=now()-interval '24 hours' OR a.version<>d.proposer_version
                OR a.state<>'active' THEN ARRAY['reject']
              ELSE ARRAY['approve','reject'] END,
            a.name,d.reason,d.evidence,d.enable,d.created
        FROM public.identity_feature_switches s LEFT JOIN admin.rollout d ON d.feature=s.name AND d.outcome IS NULL
        LEFT JOIN admin.operator_account a ON a.id=d.proposer ORDER BY s.name
        """;

    private const string Keys = """
        WITH keys AS (
          SELECT 'oidc:' || key_id AS id,key_id,'OIDC' AS registry,state,
            created_at_utc,verified_at_utc IS NOT NULL AS verified,xmin::text AS version
          FROM identity_key_references
          UNION ALL
          SELECT 'event:' || key_id,key_id,'Events',state,created_at_utc,NULL,xmin::text FROM identity_event_key_references
        )
        SELECT id,key_id,registry,state,
          'RS256 / ' || created_at_utc::text || CASE WHEN verified IS FALSE THEN ' / awaiting host verification' ELSE '' END,
          version,CASE state WHEN 'Current' THEN ARRAY['deny']
            WHEN 'Next' THEN ARRAY['promote','deny'] WHEN 'Previous' THEN ARRAY['retire','deny'] ELSE ARRAY[]::text[] END
        FROM keys ORDER BY registry,created_at_utc DESC
        """;

    private const string Delivery = """
        WITH targets AS (
          SELECT DISTINCT 'product_events' AS kind,product AS target FROM identity_client_registrations
          UNION ALL
          SELECT 'client_logout',client_id FROM identity_client_registrations WHERE backchannel_logout_uri IS NOT NULL
        )
        SELECT kind || ':' || target,target,CASE WHEN kind='product_events' THEN 'Events' ELSE 'Back-channel logout' END,
          CASE WHEN d.enabled IS FALSE THEN 'Paused' ELSE 'Enabled' END,
          concat_ws(E'\n', CASE WHEN kind='product_events' THEN
             coalesce('Retained range ' || o.low || ' to ' || o.high, 'No retained events') ||
             ' / pending ' || o.pending || ' / quarantined ' || o.quarantined END, d.reason),
          coalesce(d.xmin::text,'0'),
          ARRAY[CASE WHEN d.enabled IS FALSE THEN 'resume' ELSE 'pause' END] ||
          CASE WHEN o.low IS NOT NULL THEN ARRAY['replay'] ELSE ARRAY[]::text[] END
        FROM targets t LEFT JOIN identity_delivery_controls d ON d.scope_kind=t.kind AND d.scope_key=t.target
        LEFT JOIN LATERAL (
          SELECT min(stream_position) low,max(stream_position) high,
            count(*) FILTER (WHERE status IN ('pending','in_progress')) pending,
            count(*) FILTER (WHERE status='quarantined') quarantined
          FROM identity_event_outbox WHERE product=t.target AND t.kind='product_events'
        ) o ON true ORDER BY kind,target
        """;

    internal static async Task<IResult> ReadAsync(NpgsqlDataSource db, string area, OperatorContext actor, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand(area switch
        {
            "applications" => Clients,
            "settings" => Switches,
            "keys" => Keys,
            "events" => Delivery,
            _ => throw new ArgumentOutOfRangeException(nameof(area))
        });
        if (area == "applications")
        {
            cmd.Parameters.AddWithValue(actor.Global);
            cmd.Parameters.AddWithValue(actor.ProductScopes);
        }
        if (area == "settings")
        {
            cmd.Parameters.AddWithValue(actor.Id);
        }
        var items = new List<object>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new
            {
                id = reader.GetString(0),
                title = reader.GetString(1),
                value = reader.GetString(2),
                status = reader.GetString(3),
                detail = reader.GetString(4),
                version = reader.GetString(5),
                actions = reader.GetFieldValue<string[]>(6),
                rollout = area != "settings" || reader.IsDBNull(7) ? null : new
                {
                    proposer = reader.GetString(7),
                    reason = reader.GetString(8),
                    evidence = reader.GetString(9),
                    enable = reader.GetBoolean(10),
                    created = reader.GetDateTime(11)
                },
                invitationDays = area == "applications" ? reader.GetInt32(7) : (int?)null,
                invitationHistory = area == "applications" ? reader.GetFieldValue<string[]>(8) : null
            });
        }
        return Results.Ok(new { items });
    }
}
