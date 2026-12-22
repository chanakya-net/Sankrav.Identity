using System.Globalization;
using System.Text.Json;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Publisher;

internal sealed record DirectoryDecision(bool Approve, string Evidence, string[] PublicAddresses, string[] ApprovedAddresses);
internal sealed record ServerRequest(Guid Id, ServerIdentity Identity, string Environment, Guid? Prior, DateTimeOffset? Until)
{
    internal bool Change { get; init; }
    internal bool ConsoleOnly => Change || Identity.AdditionalOrigins != "";
}

internal static class ServerReview
{
    internal static void Map(RouteGroupBuilder secure)
    {
        secure.MapGet("/directory/requests", ServerReview.ListAsync);
        secure.MapGet("/directory/requests/{id:guid}", ServerReview.PreviewAsync);
        secure.MapPost("/directory/requests/{id:guid}", ServerReview.DecideAsync);
    }

    private const string Pending = """
        FROM admin.server_request q WHERE q.environment=$1 AND q.withdrawn_at IS NULL
          AND q.approved IS NULL AND q.requested_at>clock_timestamp()-interval '24 hours'
        """;

    internal static async Task ObserveAsync(HttpContext http, NpgsqlDataSource db)
    {
        if (http.Connection.ClientCertificate is not { } cert || http.Items["fingerprint"] is not string fingerprint)
        {
            return;
        }
        // Only an authenticated binding poll can prove possession. Throttle writes while a request is pending.
        await using var cmd = db.CreateCommand("""
            UPDATE admin.server_request SET seen_at=clock_timestamp(),certificate_expiry=$2
            WHERE certificate=$1 AND approved IS NULL AND withdrawn_at IS NULL
              AND requested_at>now()-interval '24 hours' AND (seen_at IS NULL OR seen_at<=now()-interval '1 minute')
            """);
        cmd.Parameters.AddWithValue(fingerprint);
        cmd.Parameters.AddWithValue(cert.NotAfter.ToUniversalTime());
        await cmd.ExecuteNonQueryAsync(http.RequestAborted);
    }

    internal static async Task<IResult> ListAsync(HttpContext http, NpgsqlDataSource db, IConfiguration config)
    {
        if (!WorkloadTrust.IsPrincipal(http, config, "Directory"))
        {
            return Results.Unauthorized();
        }
        await using var cmd = db.CreateCommand("""
            SELECT id,workload,owner,environment,public_origin,receiver_origin,certificate,
              coalesce(seen_at>now()-interval '5 minutes' AND certificate_expiry>now(),false)
            """ + " " + Pending + " AND NOT q.is_change AND cardinality(q.extra_origins)=0 ORDER BY requested_at");
        cmd.Parameters.AddWithValue(config["Publishing:Environment"]!);
        var rows = new List<object>();
        await using var r = await cmd.ExecuteReaderAsync(http.RequestAborted);
        while (await r.ReadAsync(http.RequestAborted))
        {
            rows.Add(new
            {
                id = r.GetGuid(0),
                workload = r.GetString(1),
                owner = r.GetString(2),
                environment = r.GetString(3),
                publicOrigin = r.GetString(4),
                receiverOrigin = r.GetString(5),
                certificate = r.GetString(6),
                seen = r.GetBoolean(7)
            });
        }
        return Results.Ok(rows);
    }

    internal static async Task<IResult> PreviewAsync(
        HttpContext http, Guid id, NpgsqlDataSource db, IConfiguration config, IRegistrationNetworkTransport transport)
    {
        if (!WorkloadTrust.IsPrincipal(http, config, "Directory"))
        {
            return Results.Unauthorized();
        }
        var ct = http.RequestAborted;
        await using var conn = await db.OpenConnectionAsync(ct);
        var request = await ReadAsync(conn, config, id, ct);
        if (request?.ConsoleOnly is true)
        {
            return Results.Conflict();
        }
        var (data, error) = await CheckAsync(conn, request, config, transport, ct);
        return error == null ? Results.Ok(new { data!.PublicAddresses, data.ApprovedAddresses }) : Problem(error);
    }

    internal static async Task<IResult> DecideAsync(
        HttpContext http, Guid id, DirectoryDecision decision, NpgsqlDataSource db, IConfiguration config,
        IRegistrationNetworkTransport transport)
    {
        if (!WorkloadTrust.IsPrincipal(http, config, "Directory"))
        {
            return Results.Unauthorized();
        }
        if (decision.Evidence == null || !WorkloadTrust.EvidencePattern().IsMatch(decision.Evidence)
            || decision.PublicAddresses == null || decision.ApprovedAddresses == null)
        {
            return Results.UnprocessableEntity(new { field = "invalid" });
        }
        var ct = http.RequestAborted;
        await using var conn = await db.OpenConnectionAsync(ct);
        var request = decision.Approve ? await ReadAsync(conn, config, id, ct) : null;
        if (request?.ConsoleOnly is true)
        {
            return Results.Conflict();
        }
        var digest = CredentialBroker.Hash(JsonSerializer.Serialize(decision));
        Attestation? data = null;
        if (request != null && decision.Approve)
        {
            var check = await CheckAsync(conn, request, config, transport, ct);
            if (check.Error != null)
            {
                return Problem(check.Error);
            }
            data = check.Data! with { Evidence = decision.Evidence };
            if (!data.PublicAddresses.SequenceEqual(decision.PublicAddresses)
                || !data.ApprovedAddresses.SequenceEqual(decision.ApprovedAddresses))
            {
                return Results.Conflict();
            }
        }
        await using var tx = await conn.BeginTransactionAsync(ct);
        await using var guard = new NpgsqlCommand("SELECT pg_advisory_xact_lock(501648983)", conn);
        await guard.ExecuteNonQueryAsync(ct);
        await using var prior = new NpgsqlCommand("""
            SELECT decision_hash FROM admin.server_request WHERE id=$1 AND environment=$2 FOR UPDATE
            """, conn);
        prior.Parameters.AddWithValue(id);
        prior.Parameters.AddWithValue(config["Publishing:Environment"]!);
        if (await prior.ExecuteScalarAsync(ct) is string recorded)
        {
            return recorded == digest ? Results.Ok() : Results.Conflict();
        }
        var current = await ReadAsync(conn, config, id, ct);
        if (current == null || current.ConsoleOnly || decision.Approve && current != request)
        {
            return Results.Conflict();
        }
        var version = Guid.NewGuid();
        if (data != null && (!await LockAuthorityAsync(conn, current, ct)
            || !await ApplyAsync(conn, current, data, version, ct)))
        {
            return Results.Conflict();
        }
        await FinishAsync(conn, id, decision, version, digest, ct);
        await tx.CommitAsync(ct);
        return Results.Ok();
    }

    private static IResult Problem(string field) =>
        field == "conflict" ? Results.Conflict() : Results.UnprocessableEntity(new { field });

    internal static async Task<ServerRequest?> ReadAsync(NpgsqlConnection conn, IConfiguration config, Guid id, CancellationToken ct)
    {
        const string sql = """
            SELECT workload,owner,public_origin,receiver_origin,certificate,environment,prior_version,
              CASE WHEN seen_at>clock_timestamp()-interval '5 minutes' AND certificate_expiry>clock_timestamp()
                THEN certificate_expiry END, array_to_string(extra_origins,chr(10)),is_change
            """ + " " + Pending + " AND q.id=$2";
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(config["Publishing:Environment"]!);
        cmd.Parameters.AddWithValue(id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? new ServerRequest(id,
            new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4))
            {
                AdditionalOrigins = r.GetString(8)
            },
            r.GetString(5), r.IsDBNull(6) ? null : r.GetGuid(6), r.IsDBNull(7) ? null : r.GetDateTime(7))
        { Change = r.GetBoolean(9) } : null;
    }

    internal static async Task<(Attestation? Data, string? Error)> CheckAsync(
        NpgsqlConnection conn, ServerRequest? request, IConfiguration config, IRegistrationNetworkTransport transport, CancellationToken ct)
    {
        if (request == null)
        {
            return (null, "conflict");
        }
        if (request.Until == null)
        {
            return (null, "certificate");
        }
        var server = request.Identity;
        if (server.Problem(config["Publishing:Zone"] ?? "") != null)
        {
            return (null, "invalid");
        }
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(6));
        try
        {
            var origins = server.Origins();
            var ips = new List<string>();
            var routes = new List<string>();
            foreach (var origin in origins)
            {
                var answers = await transport.ResolveAsync(new Uri(origin).Host, limit.Token);
                if (answers.Length is 0 or > 32)
                {
                    return (null, "dns");
                }
                var unique = answers.Select(x => x.ToString()).Distinct().Order(StringComparer.Ordinal).ToArray();
                ips.AddRange(unique);
                routes.Add(string.Join(',', unique));
            }
            var internalIps = await transport.ResolveAsync(new Uri(server.ReceiverOrigin).Host, limit.Token);
            var expiry = DateTimeOffset.UtcNow.AddDays(30);
            var data = new Attestation(server.Workload, server.Owner, request.Environment, origins,
                server.ReceiverOrigin, internalIps.Select(x => x.ToString()).Distinct().Order(StringComparer.Ordinal).ToArray(),
                ips.Distinct().Order(StringComparer.Ordinal).ToArray(),
                request.Id.ToString("D"), request.Until.Value < expiry ? request.Until.Value : expiry, server.Certificate)
            {
                OriginIps = origins.Length > 1 ? routes.ToArray() : []
            };
            // Apps in one Azure environment share an address, so the host name alone separates a public receiver from the site.
            if (!WorkloadTrust.Valid(data, config) || (!WorkloadTrust.AllowsPublicReceivers(config)
                && data.ApprovedAddresses.Intersect(data.PublicAddresses).Any()))
            {
                return (null, "network");
            }
            var error = request.Change ? await ChangeErrorAsync(conn, request, data, ct)
                : request.Prior is Guid prior ? await RenewalErrorAsync(conn, prior, data, ct) : null;
            return error == null ? (data, null) : (null, error);
        }
        catch (Exception error) when (!ct.IsCancellationRequested
            && error is System.Net.Sockets.SocketException or OperationCanceledException)
        {
            return (null, "dns");
        }
    }

    // Give the verifier a specific reason before asking for evidence. ApplyAsync checks again on write.
    private static async Task<string?> RenewalErrorAsync(
        NpgsqlConnection conn, Guid prior, Attestation data, CancellationToken ct)
    {
        const string sql = """
            SELECT expires_at,public_addresses,approved_addresses,origin_ips FROM identity_workload_directory
            WHERE version=$1 AND workload=$2 AND environment=$3
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(prior);
        cmd.Parameters.AddWithValue(data.Workload);
        cmd.Parameters.AddWithValue(data.Environment);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return "conflict";
        }
        if (r.GetDateTime(0) >= data.ExpiresAt.UtcDateTime)
        {
            return "expiry";
        }
        if (r.GetFieldValue<string[]>(3) is { Length: > 0 } pins && !pins.SequenceEqual(data.OriginIps)
            || !data.PublicAddresses.ToHashSet(StringComparer.Ordinal).SetEquals(r.GetFieldValue<string[]>(1))
            || !data.ApprovedAddresses.ToHashSet(StringComparer.Ordinal).SetEquals(r.GetFieldValue<string[]>(2)))
        {
            return "addresses";
        }
        return null;
    }

    internal static async Task<bool> LockAuthorityAsync(NpgsqlConnection conn, ServerRequest request, CancellationToken ct)
    {
        var server = request.Identity;
        var action = request.Change ? "change" : request.Prior == null ? "request" : "renew";
        string[] fields = ["servers", action, server.Workload, server.Owner, server.PublicOrigin, server.ReceiverOrigin,
            server.Certificate, request.Prior?.ToString("D") ?? "", .. server.Origins().Skip(1)];
        var intent = CredentialBroker.Hash(string.Concat(fields.Select(f => f.Length.ToString(CultureInfo.InvariantCulture) + ":" + f)));
        const string sql = """
            SELECT 1 FROM admin.server_request q
            JOIN admin.operator_account a ON a.id=q.actor AND a.version=q.actor_version
            JOIN admin.session s ON s.operator_id=a.id AND s.version=a.version
            JOIN admin.operator_proof p ON p.session_id=s.id AND p.operation_id=q.id
            WHERE q.id=$1 AND a.state='active' AND '*'=ANY(a.product_scopes)
              AND 'applications.read'=ANY(a.grants) AND 'applications.manage'=ANY(a.grants)
              AND p.grant_name='applications.manage' AND p.consumed<=p.expires AND q.requested_at<=p.expires
              AND p.intent_hash=$2 FOR SHARE OF a
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(request.Id);
        cmd.Parameters.AddWithValue(Convert.FromHexString(CredentialBroker.Hash(intent)));
        return await cmd.ExecuteScalarAsync(ct) != null;
    }

    private static async Task<string?> ChangeErrorAsync(
        NpgsqlConnection conn, ServerRequest request, Attestation data, CancellationToken ct)
    {
        const string sql = """
            SELECT EXISTS (SELECT FROM identity_workload_directory WHERE workload=$1 AND version=$2
              AND owner=$3 AND environment=$4),
              EXISTS (SELECT FROM identity_workload_directory WHERE certificate=$5 AND workload<>$1),
              EXISTS (SELECT FROM identity_products p JOIN identity_client_registrations r USING(product)
                CROSS JOIN LATERAL unnest(r.redirect_uris || r.logout_uris) uri WHERE p.workload=$1
                AND NOT (substring(uri FROM '^https://[^/]+')=ANY($6)))
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(data.Workload);
        cmd.Parameters.AddWithValue(request.Prior ?? Guid.Empty);
        cmd.Parameters.AddWithValue(data.Owner);
        cmd.Parameters.AddWithValue(data.Environment);
        cmd.Parameters.AddWithValue(data.Certificate);
        cmd.Parameters.AddWithValue(data.PublicOrigins);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        if (!r.GetBoolean(0) || r.GetBoolean(1))
        {
            return "conflict";
        }
        return r.GetBoolean(2) ? "inUse" : null;
    }

    internal static async Task<bool> ApplyAsync(
        NpgsqlConnection conn, ServerRequest request, Attestation data, Guid version, CancellationToken ct)
    {
        const string create = """
            INSERT INTO identity_workload_directory(workload,owner,environment,public_origins,receiver_origin,
                approved_addresses,public_addresses,version,evidence,expires_at,certificate,origin_ips)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING
            """;
        const string renew = """
            UPDATE identity_workload_directory SET version=$8,evidence=$9,expires_at=$10,origin_ips=$12
            WHERE workload=$1 AND owner=$2 AND environment=$3 AND public_origins=$4 AND receiver_origin=$5
              AND approved_addresses @> $6 AND approved_addresses <@ $6 AND public_addresses @> $7 AND public_addresses <@ $7
              AND certificate=$11 AND version=$13 AND expires_at<$10 AND (cardinality(origin_ips)=0 OR origin_ips=$12)
            """;
        const string change = """
            UPDATE identity_workload_directory SET public_origins=$4,receiver_origin=$5,
              approved_addresses=$6,public_addresses=$7,version=$8,evidence=$9,expires_at=$10,certificate=$11,origin_ips=$12
            WHERE workload=$1 AND owner=$2 AND environment=$3 AND version=$13
            """;
        if (request.Change)
        {
            // Activation locks this same row. Re-evaluate live callbacks after any in-flight activation commits.
            await using var guard = new NpgsqlCommand(
                "SELECT 1 FROM identity_workload_directory WHERE workload=$1 AND version=$2 FOR UPDATE", conn);
            guard.Parameters.AddWithValue(data.Workload);
            guard.Parameters.AddWithValue(request.Prior ?? Guid.Empty);
            if (await guard.ExecuteScalarAsync(ct) == null || await ChangeErrorAsync(conn, request, data, ct) != null)
            {
                return false;
            }
        }
        await using var cmd = new NpgsqlCommand(request.Change ? change : request.Prior == null ? create : renew, conn);
        foreach (var value in new object[] { data.Workload, data.Owner, data.Environment, data.PublicOrigins,
            data.ReceiverOrigin, data.ApprovedAddresses, data.PublicAddresses, version, data.Evidence,
            data.ExpiresAt.ToUniversalTime(), data.Certificate, data.OriginIps })
        {
            cmd.Parameters.AddWithValue(value);
        }
        if (request.Prior is Guid previous)
        {
            cmd.Parameters.AddWithValue(previous);
        }
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    internal static async Task FinishAsync(
        NpgsqlConnection conn, Guid id, DirectoryDecision decision, Guid version, string digest, CancellationToken ct)
    {
        const string sql = """
            WITH changed AS (
                UPDATE admin.server_request SET approved=$2,decided_at=clock_timestamp(),evidence=$3,
                   result_version=CASE WHEN $2 THEN $4::uuid END,decision_hash=$5 WHERE id=$1 RETURNING id
            ) INSERT INTO identity_publication_history(outcome,detail)
            SELECT CASE WHEN $2 THEN 'directory.approved' ELSE 'directory.declined' END,id::text FROM changed
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(decision.Approve);
        cmd.Parameters.AddWithValue(decision.Evidence);
        cmd.Parameters.AddWithValue(version);
        cmd.Parameters.AddWithValue(digest);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
