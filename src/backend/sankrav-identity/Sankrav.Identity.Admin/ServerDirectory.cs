using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Admin;

internal sealed record ServerCommand(
    Guid OperationId, string Action, string Workload, string Owner, string PublicOrigin, string ReceiverOrigin,
    string Certificate, string Version)
{
    public string[] ExtraOrigins { get; init; } = [];

    internal string Intent() => OperatorContext.CommandIntent(
        ["servers", Action, Workload, Owner, PublicOrigin, ReceiverOrigin, Certificate, Version, .. ExtraOrigins]);
}

internal sealed class ServerDirectory(
    NpgsqlDataSource db, OperatorContext actor, SetupQueries queries, IConfiguration configuration)
{
    private const string Manage = "applications.manage";
    private const string Read = "applications.read";
    private string Zone => configuration["Publishing:Zone"]?.Trim().ToLowerInvariant() ??
        (queries.EnvironmentName is "development" or "test" or "local" ? "sankrav.test" : "");

    internal static void Map(RouteGroupBuilder api)
    {
        ServerDecisions.Map(api);
        api.MapGet("/servers", (ServerDirectory service, CancellationToken ct) => service.ListAsync(ct)).RequireGrant(Read);
        api.MapPost("/servers", (ServerCommand command, ServerDirectory service, CancellationToken ct) =>
            service.ChangeAsync(command, ct)).RequireGrant(Manage);
    }

    internal static async ValueTask<object?> AuditDeniedAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        var result = await next(invocation);
        if (result is IStatusCodeHttpResult { StatusCode: >= 400 } && HttpMethods.IsPost(invocation.HttpContext.Request.Method))
        {
            var http = invocation.HttpContext;
            var context = http.RequestServices.GetRequiredService<OperatorContext>();
            if (context.Id != Guid.Empty)
            {
                var source = http.RequestServices.GetRequiredService<NpgsqlDataSource>();
                await using var conn = await source.OpenConnectionAsync(http.RequestAborted);
                await OperatorAudit.WriteAsync(conn, context.Name, "servers.denied", "Rejected", http.RequestAborted);
            }
        }
        return result;
    }

    private async Task<IResult> ListAsync(CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!actor.Global || !await actor.LockGrantAsync(conn, Read, ct))
        {
            return Results.StatusCode(403);
        }
        const string sql = """
            SELECT d.workload,d.owner,d.public_origins,d.receiver_origin,d.certificate,d.version,d.expires_at,p.product
            FROM public.identity_workload_directory d LEFT JOIN public.identity_products p ON p.workload=d.workload
            WHERE d.environment=$1 ORDER BY d.workload
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(queries.EnvironmentName);
        var servers = new List<object>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            servers.Add(new
            {
                workload = r.GetString(0),
                owner = r.GetString(1),
                origins = r.GetFieldValue<string[]>(2),
                receiverOrigin = r.GetString(3),
                certificate = r.GetString(4),
                version = r.GetGuid(5),
                expiresAt = r.GetDateTime(6),
                product = r.IsDBNull(7) ? null : r.GetString(7)
            });
        }
        await r.CloseAsync();
        var requests = await RequestsAsync(conn, ct);
        return Results.Ok(new { environment = queries.EnvironmentName, zone = Zone, servers, requests });
    }

    private async Task<List<object>> RequestsAsync(NpgsqlConnection conn, CancellationToken ct)
    {
        const string sql = """
            SELECT q.id,workload,owner,public_origin,receiver_origin,certificate,requested_at,
                CASE WHEN approved THEN 'approved' WHEN approved=false THEN 'declined'
                     WHEN withdrawn_at IS NOT NULL THEN 'withdrawn'
                     WHEN requested_at<=now()-interval '24 hours' THEN 'expired' ELSE 'pending' END,
                coalesce(seen_at>now()-interval '5 minutes' AND certificate_expiry>now(),false),
                a.name,actor=$2,checked_at,
                CASE WHEN checked_at>now()-interval '90 seconds' THEN check_result ELSE 'waiting' END,
                public_ips,private_ips,
                EXISTS (SELECT FROM admin.server_review v WHERE v.request_id=q.id AND v.completed_at IS NULL),
                (SELECT u.name FROM admin.server_review v JOIN admin.operator_account u ON u.id=v.reviewer
                 WHERE v.request_id=q.id AND v.completed_at IS NOT NULL AND v.failure IS NULL
                 ORDER BY v.completed_at DESC LIMIT 1),seen_at IS NULL,
                extra_origins,is_change,prior_version,origin_ips
            FROM admin.server_request q JOIN admin.operator_account a ON a.id=q.actor WHERE environment=$1 AND
              (requested_at>now()-interval '24 hours' OR q.id IN (
                SELECT id FROM admin.server_request WHERE environment=$1 ORDER BY requested_at DESC LIMIT 50))
            ORDER BY requested_at DESC
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(queries.EnvironmentName);
        cmd.Parameters.AddWithValue(actor.Id);
        var requests = new List<object>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var check = r.GetBoolean(8) ? r.GetString(12) : r.GetBoolean(17) ? "waiting" : "certificate";
            var display = check == "ready" && actor.Grants.Contains("applications.approve") && !r.GetBoolean(10);
            requests.Add(new
            {
                id = r.GetGuid(0),
                workload = r.GetString(1),
                owner = r.GetString(2),
                publicOrigin = r.GetString(3),
                receiverOrigin = r.GetString(4),
                certificate = r.GetString(5),
                requestedAt = r.GetDateTime(6),
                state = r.GetString(7),
                seen = r.GetBoolean(8),
                requestedBy = r.GetString(9),
                mine = r.GetBoolean(10),
                checkedAt = check is "waiting" or "certificate" || r.IsDBNull(11) ? (DateTime?)null : r.GetDateTime(11),
                check,
                publicAddresses = display ? r.GetFieldValue<string[]>(13) : [],
                approvedAddresses = display ? r.GetFieldValue<string[]>(14) : [],
                reviewing = r.GetBoolean(15),
                extraOrigins = r.GetFieldValue<string[]>(18),
                change = r.GetBoolean(19),
                priorVersion = r.IsDBNull(20) ? (Guid?)null : r.GetGuid(20),
                originIps = display ? r.GetFieldValue<string[]>(21) : [],
                reviewer = r.IsDBNull(16) ? null : r.GetString(16)
            });
        }
        return requests;
    }

    private async Task<IResult> ChangeAsync(ServerCommand input, CancellationToken ct)
    {
        if (input.ExtraOrigins.Length > 11 || input.ExtraOrigins.Any(o => string.IsNullOrEmpty(o) || o.Any(char.IsControl)))
        {
            return Results.UnprocessableEntity(new { field = "extraOrigins" });
        }
        var identity = new ServerIdentity(input.Workload, input.Owner, input.PublicOrigin, input.ReceiverOrigin, input.Certificate)
        {
            AdditionalOrigins = string.Join('\n', input.ExtraOrigins)
        };
        if (input.OperationId == Guid.Empty || input.Action is not ("request" or "renew" or "change" or "withdraw")
            || (input.Action == "request" ? input.Version != "" : !Guid.TryParseExact(input.Version, "D", out _)))
        {
            return Results.BadRequest();
        }
        if (input.Action != "withdraw" && identity.Problem(Zone) is { } field)
        {
            return Results.UnprocessableEntity(new { field });
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!actor.Global || !actor.Grants.Contains(Read) || !await actor.LockGrantAsync(conn, Manage, ct))
        {
            return Results.StatusCode(403);
        }
        var intent = input.Intent();
        var replay = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "servers", intent, ct);
        if (replay != null)
        {
            return replay;
        }
        if (!await actor.LockProofAsync(conn, Manage, input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        await using var guard = new NpgsqlCommand("SELECT pg_advisory_xact_lock(501648983)", conn);
        await guard.ExecuteNonQueryAsync(ct);
        if (!await RecordAsync(conn, input, ct))
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "servers." + input.Action, input.Workload + " " + input.OperationId, ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private async Task<bool> RecordAsync(NpgsqlConnection conn, ServerCommand input, CancellationToken ct)
    {
        const string withdraw = """
            UPDATE admin.server_request SET withdrawn_at=clock_timestamp()
            WHERE environment=$1 AND workload=$2 AND owner=$3 AND public_origin=$4 AND receiver_origin=$5
              AND certificate=$6 AND id=$7 AND extra_origins=$8 AND approved IS NULL AND withdrawn_at IS NULL
              AND requested_at>clock_timestamp()-interval '24 hours'
            """;
        const string request = """
            INSERT INTO admin.server_request(environment,workload,owner,public_origin,receiver_origin,certificate,
              prior_version,extra_origins,id,actor,actor_version,is_change)
            SELECT $1,$2,$3,$4,$5,$6,$7::uuid,$8,$9,$10,$11,$12 WHERE NOT EXISTS (
              SELECT FROM admin.server_request WHERE (workload=$2 OR certificate=$6)
                AND approved IS NULL AND withdrawn_at IS NULL AND requested_at>clock_timestamp()-interval '24 hours')
            AND CASE WHEN $7 IS NULL THEN NOT EXISTS (
                SELECT FROM public.identity_workload_directory WHERE workload=$2 OR certificate=$6)
              ELSE EXISTS (SELECT FROM public.identity_workload_directory WHERE version=$7 AND environment=$1
                AND workload=$2 AND owner=$3 AND ($12 OR
                  (certificate=$6 AND public_origins=ARRAY[$4] || $8 AND receiver_origin=$5))) END
            AND NOT EXISTS (SELECT FROM public.identity_workload_directory WHERE workload<>$2 AND certificate=$6)
            """;
        await using var cmd = new NpgsqlCommand(input.Action == "withdraw" ? withdraw : request, conn);
        cmd.Parameters.AddWithValue(queries.EnvironmentName);
        cmd.Parameters.AddWithValue(input.Workload);
        cmd.Parameters.AddWithValue(input.Owner);
        cmd.Parameters.AddWithValue(input.PublicOrigin);
        cmd.Parameters.AddWithValue(input.ReceiverOrigin);
        cmd.Parameters.AddWithValue(input.Certificate);
        cmd.Parameters.AddWithValue(input.Version == "" ? DBNull.Value : Guid.Parse(input.Version));
        cmd.Parameters.AddWithValue(input.ExtraOrigins);
        if (input.Action != "withdraw")
        {
            cmd.Parameters.AddWithValue(input.OperationId);
            cmd.Parameters.AddWithValue(actor.Id);
            cmd.Parameters.AddWithValue(actor.Version);
            cmd.Parameters.AddWithValue(input.Action == "change");
        }
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }
}
