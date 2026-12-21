using System.Text.Json;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Admin;

internal sealed record Setup(
    Guid Id, Guid Creator, long Version, SetupFields Fields, bool NewProduct, Guid ApplicationId,
    int Step, long BaseRevision, Guid? DraftId, string? OriginalVersion, string? Feedback, DateTimeOffset UpdatedAt, bool Closed);

internal sealed record CurrentClient(
    string ClientId, string Product, long Revision, SetupFields Fields, string Version, bool Held, bool Disabled, int InvitationDays);

internal sealed record ProductPolicy(
    string Product, string Owner, string Workload, string EventEndpoint, bool EventConfirmation, long Generation, string[] Clients,
    string[] Backchannels);

internal sealed class SetupQueries(
    NpgsqlDataSource db, OperatorContext actor, IHostEnvironment environment, IConfiguration configuration, TimeProvider clock)
{
    internal string EnvironmentName => environment.EnvironmentName.ToLowerInvariant();
    internal string Issuer => configuration["IdentityPlatform:IssuerUri"]?.TrimEnd('/') ?? "";

    internal async Task<IResult> IndexAsync(CancellationToken ct)
    {
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(connection, "applications.read", ct))
        {
            return Results.StatusCode(403);
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT s.id,s.product,s.client_id,s.updated_at,s.creator,s.fields->>'DisplayName',s.step,
                d.state,d.approved_at,d.evidence_expires,s.base_revision,s.closed
            FROM public.identity_application_setups s
            LEFT JOIN public.identity_registration_drafts d ON d.id=s.draft_id
            WHERE NOT s.discarded AND ($1 OR (NOT s.new_product OR s.closed) AND s.product=ANY($2))
              AND (s.creator=$3 OR d.id IS NOT NULL)
            ORDER BY s.closed,s.updated_at DESC,s.id
            """;
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        cmd.Parameters.AddWithValue(actor.Id);
        var items = new List<object>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var now = clock.GetUtcNow();
        while (await reader.ReadAsync(ct))
        {
            items.Add(new
            {
                id = reader.GetGuid(0),
                product = reader.GetString(1),
                clientId = reader.GetString(2),
                updatedAt = reader.GetDateTime(3),
                mine = reader.GetGuid(4) == actor.Id,
                displayName = reader.GetString(5),
                step = reader.GetInt32(6),
                state = reader.IsDBNull(7) ? "editing" : State(reader.GetString(7), Time(reader, 8), Time(reader, 9), now),
                revision = reader.GetInt64(10) + 1,
                closed = reader.GetBoolean(11)
            });
        }
        await reader.CloseAsync();
        var products = await ProductsAsync(connection, "", ct);
        var directory = await DirectoryAsync(connection, now, ct);
        return Results.Ok(new { items, products, directory, issuer = Issuer, environment = EnvironmentName, actor.Global });
    }

    internal async Task<IResult> ReadAsync(Guid id, CancellationToken ct)
    {
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(connection, "applications.read", ct))
        {
            return Results.StatusCode(403);
        }
        var setup = await LockSetupAsync(connection, id, ct);
        if (setup is null || setup.Creator != actor.Id && setup.DraftId is null)
        {
            return Results.NotFound();
        }
        var current = await CurrentAsync(connection, setup.Fields.ClientId, ct);
        var prior = current?.Fields;
        object? review = null;
        if (setup.DraftId is Guid draft)
        {
            review = await ReviewAsync(connection, draft, setup, clock.GetUtcNow(), ct);
            if (review is null)
            {
                return Results.Conflict();
            }
        }
        return Results.Ok(new
        {
            setup.Id,
            setup.Version,
            setup.Fields,
            setup.NewProduct,
            setup.Step,
            setup.BaseRevision,
            setup.UpdatedAt,
            setup.Feedback,
            setup.Closed,
            mine = setup.Creator == actor.Id,
            current,
            prior,
            review
        });
    }

    internal async Task<Setup?> LockSetupAsync(NpgsqlConnection conn, Guid id, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id,creator,version,fields,new_product,application_id,step,base_revision,draft_id,original_version,
              feedback,updated_at,closed FROM public.identity_application_setups
            WHERE id=$1 AND NOT discarded AND ($2 OR (NOT new_product OR closed) AND product=ANY($3))
            FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? new(
            r.GetGuid(0), r.GetGuid(1), r.GetInt64(2), JsonSerializer.Deserialize<SetupFields>(r.GetString(3))!,
            r.GetBoolean(4), r.GetGuid(5), r.GetInt32(6), r.GetInt64(7), r.IsDBNull(8) ? null : r.GetGuid(8),
            Text(r, 9), Text(r, 10), r.GetDateTime(11), r.GetBoolean(12)) : null;
    }

    internal async Task<List<ProductPolicy>> ProductsAsync(NpgsqlConnection conn, string product, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT product, owner, workload, event_endpoint, event_confirmation, generation,
              ARRAY(SELECT client_id FROM public.identity_client_registrations r WHERE r.product=p.product ORDER BY client_id),
              ARRAY(SELECT coalesce(backchannel_logout_uri,'') FROM public.identity_client_registrations r
                WHERE r.product=p.product ORDER BY client_id)
            FROM public.identity_products p
            WHERE ($1='' OR product=$1) AND ($2 OR product=ANY($3)) ORDER BY product
            """;
        cmd.Parameters.AddWithValue(product);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        var result = new List<ProductPolicy>();
        while (await r.ReadAsync(ct))
        {
            result.Add(new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3),
                r.GetBoolean(4), r.GetInt64(5), r.GetFieldValue<string[]>(6), r.GetFieldValue<string[]>(7)));
        }
        return result;
    }

    internal async Task<List<Destination>> DirectoryAsync(NpgsqlConnection conn, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT workload,owner,public_origins,receiver_origin,version,evidence,expires_at
            FROM public.identity_workload_directory d
            WHERE environment=$1 AND expires_at>$2
              AND ($3 OR EXISTS (SELECT 1 FROM public.identity_products p WHERE p.workload=d.workload AND p.product=ANY($4)))
            ORDER BY owner,workload
            """;
        cmd.Parameters.AddWithValue(EnvironmentName);
        cmd.Parameters.AddWithValue(now);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        var result = new List<Destination>();
        while (await r.ReadAsync(ct))
        {
            result.Add(new(r.GetString(0), r.GetString(1), r.GetFieldValue<string[]>(2),
                r.GetString(3), r.GetGuid(4), r.GetString(5), r.GetDateTime(6)));
        }
        return result;
    }

    internal async Task<CurrentClient?> CurrentAsync(NpgsqlConnection conn, string client, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT r.client_id,r.product,r.active_revision,d.candidate,r.xmin::text,r.admission_held,r.disabled,r.invitation_days,
              p.event_confirmation,r.event_endpoint_uri
            FROM public.identity_client_registrations r
            JOIN public.identity_products p ON p.product=r.product
            JOIN public.identity_registration_drafts d ON d.client_id=r.client_id AND d.base_revision=r.active_revision-1
              AND d.generation IS NOT NULL AND d.cancelled_at IS NULL
            WHERE r.client_id=$1 AND ($2 OR r.product=ANY($3))
            """;
        cmd.Parameters.AddWithValue(client);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return null;
        }
        var events = new Uri(r.GetString(9));
        var fields = SetupFields.From(JsonSerializer.Deserialize<PublishingCandidate>(r.GetString(3))!) with
        {
            InvitationDays = r.GetInt32(7),
            EventConfirmation = r.GetBoolean(8),
            Receiver = events.GetLeftPart(UriPartial.Authority),
            EventPath = events.AbsolutePath
        };
        return new(client, r.GetString(1), r.GetInt64(2), fields, r.GetString(4), r.GetBoolean(5), r.GetBoolean(6), r.GetInt32(7));
    }

    // The review and the locked command evaluate the same registration, product and ownership versions.
    internal const string FreshSql = """
        d.base_revision=coalesce(r.active_revision,0) AND d.candidate->>'RegistrationVersion' IS NOT DISTINCT FROM r.xmin::text
        AND d.candidate->>'ProductGeneration'=coalesce(p.generation,0)::text
        AND EXISTS(SELECT 1 FROM public.identity_workload_directory w
          WHERE w.workload=d.candidate->>'Workload' AND w.version::text=d.candidate->>'DestinationVersion'
            AND w.expires_at>clock_timestamp() AND w.evidence=d.candidate->>'Evidence'
            AND w.owner=d.candidate->'Registration'->>'Owner'
            AND w.environment=d.candidate->'Registration'->>'Environment')
        """;

    private static async Task<object?> ReviewAsync(NpgsqlConnection conn, Guid id, Setup setup, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT d.digest,d.state,d.reason,d.recorded_at,d.approved_at,d.approval_reason,d.failure,d.evidence_expires,
              d.release_at, d.candidate, submitter.name, reviewer.name, {FreshSql} AS fresh,
              b.acknowledged_at,b.smoke,
              (SELECT a.recorded_at FROM public.identity_application_operations o
                 LEFT JOIN public.identity_rehearsal a ON a.operation=o.id
                 WHERE o.draft_id=d.id AND o.action='test' ORDER BY o.requested_at DESC,o.id LIMIT 1)
            FROM public.identity_registration_drafts d
            LEFT JOIN public.identity_bindings b ON b.candidate_id=d.id
            JOIN admin.operator_account submitter ON submitter.id=d.proposer
            LEFT JOIN admin.operator_account reviewer ON reviewer.id=d.approver
            LEFT JOIN public.identity_client_registrations r ON r.client_id=d.client_id
            LEFT JOIN public.identity_products p ON p.product=d.product
            WHERE d.id=$1 AND d.cancelled_at IS NULL
            """;
        cmd.Parameters.AddWithValue(id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return null;
        }
        var candidate = JsonSerializer.Deserialize<PublishingCandidate>(r.GetString(9))!;
        // Never approve one payload while displaying another, even if the editable copy is damaged.
        if (candidate.Digest() != r.GetString(0) || candidate.BaseRevision != setup.BaseRevision
            || JsonSerializer.Serialize(SetupFields.From(candidate)) != JsonSerializer.Serialize(setup.Fields))
        {
            return null;
        }
        var approvedAt = Time(r, 4);
        var evidenceExpires = Time(r, 7);
        var state = State(r.GetString(1), approvedAt, evidenceExpires, now);
        var review = new
        {
            id,
            state,
            digest = r.GetString(0),
            reason = r.GetString(2),
            submittedAt = r.GetDateTime(3),
            approvedAt,
            approvalExpires = approvedAt?.AddHours(24),
            approvalReason = Text(r, 5),
            failure = Text(r, 6),
            evidenceExpires,
            releaseAt = Time(r, 8),
            candidate.Issuer,
            candidate.Registration.Owner,
            candidate.DestinationVersion,
            candidate.Evidence,
            fresh = r.GetBoolean(12),
            acknowledgedAt = Time(r, 13),
            smoke = r.IsDBNull(14) ? (bool?)null : r.GetBoolean(14),
            rehearsalAt = Time(r, 15),
            proposer = r.GetString(10),
            approver = Text(r, 11)
        };
        await r.CloseAsync();
        var operations = await ReadOperationsAsync(conn, id, ct);
        return new { decision = review, operations };
    }

    internal async Task<IResult> OperationAsync(Guid id, CancellationToken ct)
    {
        await using var connection = await db.OpenConnectionAsync(ct);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT d.id FROM public.identity_registration_drafts d
            JOIN public.identity_application_operations o ON o.draft_id=d.id
            JOIN public.identity_application_setups s ON s.id=d.setup_id
            WHERE o.id=$1 AND ($2 OR (NOT s.new_product OR s.closed) AND d.product=ANY($3))
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        if (await cmd.ExecuteScalarAsync(ct) is not Guid draft)
        {
            return Results.NotFound();
        }
        return Results.Ok((await ReadOperationsAsync(connection, draft, ct, id)).Single());
    }

    private static async Task<List<object>> ReadOperationsAsync(
        NpgsqlConnection conn, Guid draft, CancellationToken ct, Guid? operation = null)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id,action,status,requested_at,completed_at,failure,checks,reason
            FROM public.identity_application_operations WHERE draft_id=$1 AND ($2::uuid IS NULL OR id=$2)
            ORDER BY requested_at DESC,id LIMIT 20
            """;
        cmd.Parameters.AddWithValue(draft);
        cmd.Parameters.AddWithValue((object?)operation ?? DBNull.Value);
        var items = new List<object>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new
            {
                id = reader.GetGuid(0),
                action = reader.GetString(1),
                status = reader.GetString(2),
                requestedAt = reader.GetDateTime(3),
                completedAt = Time(reader, 4),
                failure = Text(reader, 5),
                checks = JsonSerializer.Deserialize<JsonElement>(reader.GetString(6)),
                reason = reader.GetString(7)
            });
        }
        return items;
    }

    private static DateTimeOffset? Time(NpgsqlDataReader r, int column) => r.IsDBNull(column) ? null : r.GetDateTime(column);
    private static string? Text(NpgsqlDataReader r, int column) => r.IsDBNull(column) ? null : r.GetString(column);

    internal static string State(string raw, DateTimeOffset? approved, DateTimeOffset? evidence, DateTimeOffset now)
    {
        if (raw is "live" or "applying" or "held" || approved is null)
        {
            return raw;
        }
        if (approved.Value.AddHours(24) <= now)
        {
            return "expired";
        }
        return raw == "submitted" || evidence <= now ? "approved" : raw;
    }
}
