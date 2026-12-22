using Npgsql;
using Sankrav.Identity.Application.Publishing;
using System.Text.Json;

namespace Sankrav.Identity.Admin;

internal sealed record Decision(Guid OperationId, string Digest, string Reason);

internal static class RegistrationDrafts
{
    private static readonly Dictionary<string, string> Permissions = new(StringComparer.Ordinal)
    {
        ["approve"] = "applications.approve",
        ["return"] = "applications.approve",
        ["cancel"] = "applications.manage",
        ["verify"] = "applications.validate",
        ["publish"] = "applications.publish",
        ["activate"] = "applications.publish",
        ["recover"] = "applications.emergency"
    };

    internal static void Map(RouteGroupBuilder api)
    {
        var publishing = api.MapGroup("").AddEndpointFilter(AuditDeniedAsync);
        ApplicationSetups.Map(publishing);
        ApplicationTests.Map(publishing);
        api.MapGet("/applications/{clientId}/revisions", RegistrationHistory.ListAsync).RequireGrant("applications.read", true);
        foreach (var (action, permission) in Permissions)
        {
            publishing.MapPost("/registration-drafts/{id:guid}/" + action,
                (Guid id, Decision input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct) =>
                    DecideAsync(id, action, input, actor, db, ct)).RequireGrant(permission, true);
        }
    }

    private static async ValueTask<object?> AuditDeniedAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        var result = await next(invocation);
        var http = invocation.HttpContext;
        if (HttpMethods.IsGet(http.Request.Method) || result is not IStatusCodeHttpResult { StatusCode: >= 400 })
        {
            return result;
        }

        var actor = http.RequestServices.GetRequiredService<OperatorContext>();
        var db = http.RequestServices.GetRequiredService<NpgsqlDataSource>();
        var action = invocation.Arguments.Select(a => a switch
        {
            StartSetup => "start",
            SaveSetup => "save",
            DiscardSetup => "discard",
            SubmitSetup => "submit",
            Decision => (http.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText?.Split('/').Last(),
            _ => null
        }).FirstOrDefault(key => key is not null)
            ?? (http.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText?.Split('/').Last() ?? "request";
        await using var conn = await db.OpenConnectionAsync(http.RequestAborted);
        await OperatorAudit.WriteAsync(conn, actor.Name, $"applications.{action}", "Rejected", http.RequestAborted);
        return result;
    }

    internal static string Intent(Guid id, string action, Decision input) =>
        OperatorContext.CommandIntent("publishing", id.ToString("D"), action, input.Digest, input.Reason.Trim());

    private static async Task<IResult> DecideAsync(
        Guid id, string action, Decision input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (input.OperationId == Guid.Empty || !OperatorContext.ValidReason(input.Reason) || input.Digest.Length != 64)
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var grant = Permissions[action];
        if (!await LockActorsAsync(conn, id, actor, action, ct) || !await actor.LockGrantAsync(conn, grant, ct))
        {
            return Results.StatusCode(403);
        }
        var intent = Intent(id, action, input);
        var replay = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "publishing", intent, ct);
        if (replay is not null)
        {
            return replay;
        }
        if (!await actor.LockProofAsync(conn, grant, input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }

        var draft = await LockDraftAsync(conn, id, ct);
        if (draft is null || draft.Digest != input.Digest || draft.Candidate.Digest() != input.Digest
            || !Allowed(draft, action, actor))
        {
            return Results.Conflict();
        }
        var request = new Request(id, actor, action, input, intent);
        var changed = action switch
        {
            "approve" => await request.ApproveAsync(conn, ct),
            "return" or "cancel" => await request.WithdrawAsync(conn, ct),
            "recover" => await request.RecoverAsync(conn, ct),
            _ => await request.EnqueueAsync(conn, ct)
        };
        if (!changed)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "applications." + action, $"{id:D} · {input.OperationId:D} · {input.Reason}", ct);
        await tx.CommitAsync(ct);
        var receipt = new { input.OperationId };
        return action is "approve" or "return" or "cancel" or "recover"
            ? Results.Ok(receipt)
            : Results.Accepted($"/admin/v1/application-operations/{input.OperationId:D}", receipt);
    }

    private static async Task<bool> LockActorsAsync(
        NpgsqlConnection conn, Guid id, OperatorContext actor, string action, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT count(*) FROM (
              SELECT o.id FROM admin.operator_account o
              JOIN public.identity_registration_drafts d ON d.id=$1
              JOIN public.identity_application_setups s ON s.id=d.setup_id
              WHERE o.state='active'
                AND ($5 OR (NOT s.new_product AND d.product=ANY($6)))
                AND ('*'=ANY(o.product_scopes) OR NOT s.new_product AND d.product=ANY(o.product_scopes))
                AND ((o.id=d.proposer AND o.version=d.proposer_version AND 'applications.manage'=ANY(o.grants))
                  OR (o.id=$2 AND o.version=$3 AND $4=ANY(o.grants)))
              ORDER BY o.id FOR SHARE OF o
            ) actors
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(Permissions[action]);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        return await cmd.ExecuteScalarAsync(ct) is long count && (count == 2 || action is "return" or "cancel" && count == 1);
    }

    private sealed record Frozen(
        PublishingCandidate Candidate, Guid Proposer, string Digest, string State, bool Held, bool Fresh, bool Busy);

    private static async Task<Frozen?> LockDraftAsync(NpgsqlConnection conn, Guid id, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM public.identity_application_setups WHERE draft_id=$1 FOR UPDATE";
        cmd.Parameters.AddWithValue(id);
        if (await cmd.ExecuteScalarAsync(ct) is null)
        {
            return null;
        }
        cmd.Parameters.Clear();
        cmd.CommandText = $"""
            SELECT d.candidate,d.proposer,d.digest,d.state,d.approved_at,d.evidence_expires,clock_timestamp(),
              coalesce(r.admission_held,false),
              {SetupQueries.FreshSql},
              EXISTS(SELECT 1 FROM public.identity_application_operations o WHERE o.draft_id=d.id AND status IN ('queued','running'))
            FROM public.identity_registration_drafts d
            JOIN public.identity_application_setups s ON s.draft_id=d.id AND s.id=d.setup_id
            LEFT JOIN public.identity_client_registrations r ON r.client_id=d.client_id
            LEFT JOIN public.identity_products p ON p.product=d.product
            WHERE d.id=$1 AND d.cancelled_at IS NULL AND d.generation IS NULL
            FOR UPDATE OF d
            """;
        cmd.Parameters.AddWithValue(id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return null;
        }
        var candidate = JsonSerializer.Deserialize<PublishingCandidate>(r.GetString(0))!;
        var state = SetupQueries.State(r.GetString(3), r.IsDBNull(4) ? null : r.GetDateTime(4),
            r.IsDBNull(5) ? null : r.GetDateTime(5), r.GetDateTime(6));
        return new(candidate, r.GetGuid(1), r.GetString(2), state, r.GetBoolean(7), r.GetBoolean(8), r.GetBoolean(9));
    }

    private static bool Allowed(Frozen draft, string action, OperatorContext actor)
    {
        if (action == "cancel")
        {
            return draft.Proposer == actor.Id;
        }
        if (draft.Proposer == actor.Id)
        {
            return false;
        }
        if (action == "return")
        {
            return true;
        }
        if (!draft.Fresh || draft.Busy)
        {
            return false;
        }
        return action switch
        {
            "approve" => draft.State == "submitted",
            "recover" => draft.Held && draft.State == "published" && actor.Global,
            "verify" => draft.State is "approved" or "verified",
            "publish" => draft.State == "verified",
            "activate" => draft.State == "published",
            _ => false
        };
    }

    private sealed class Request(Guid id, OperatorContext actor, string action, Decision input, string intent)
    {
        internal async Task<bool> ApproveAsync(NpgsqlConnection conn, CancellationToken ct)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                UPDATE public.identity_registration_drafts SET approver=$2,approver_version=$3,approval_operation=$4,
                    approval_reason=$5,approved_at=clock_timestamp()
                WHERE id=$1 AND approved_at IS NULL AND proposer<>$2
                """;
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(actor.Id);
            cmd.Parameters.AddWithValue(actor.Version);
            cmd.Parameters.AddWithValue(input.OperationId);
            cmd.Parameters.AddWithValue(input.Reason.Trim());
            return await cmd.ExecuteNonQueryAsync(ct) == 1;
        }

        internal async Task<bool> RecoverAsync(NpgsqlConnection conn, CancellationToken ct)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                UPDATE public.identity_registration_drafts SET release_by=$2, release_version=$3, release_at=clock_timestamp(),
                    release_operation=$4, release_reason=$5
                WHERE id=$1 AND proposer<>$2
                """;
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(actor.Id);
            cmd.Parameters.AddWithValue(actor.Version);
            cmd.Parameters.AddWithValue(input.OperationId);
            cmd.Parameters.AddWithValue(input.Reason.Trim());
            return await cmd.ExecuteNonQueryAsync(ct) == 1;
        }

        internal async Task<bool> WithdrawAsync(NpgsqlConnection conn, CancellationToken ct)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                WITH withdrawn AS (
                  UPDATE public.identity_registration_drafts SET cancelled_at=now(),cancelled_by=$2,cancellation_reason=$3
                  WHERE id=$1 AND generation IS NULL RETURNING id
                )
                UPDATE public.identity_application_setups s SET draft_id=NULL,version=version+1,feedback=$3,
                    updated_at=now(),step=1,discarded=$4
                FROM withdrawn WHERE s.draft_id=withdrawn.id AND NOT s.closed
                """;
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(actor.Id);
            cmd.Parameters.AddWithValue(input.Reason.Trim());
            cmd.Parameters.AddWithValue(action == "cancel");
            return await cmd.ExecuteNonQueryAsync(ct) == 1;
        }

        internal async Task<bool> EnqueueAsync(NpgsqlConnection conn, CancellationToken ct)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO public.identity_application_operations
                  (id,draft_id,action,actor,actor_version,reason,intent_hash,requested_at,expires_at)
                SELECT $1,$2,$3,$4,$5,$6,$7,clock_timestamp(),expires FROM admin.operator_proof
                WHERE session_id=$8 AND operation_id=$1 AND consumed IS NOT NULL AND expires>clock_timestamp()
                ON CONFLICT DO NOTHING
                """;
            cmd.Parameters.AddWithValue(input.OperationId);
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(action);
            cmd.Parameters.AddWithValue(actor.Id);
            cmd.Parameters.AddWithValue(actor.Version);
            cmd.Parameters.AddWithValue(input.Reason.Trim());
            cmd.Parameters.AddWithValue(intent);
            cmd.Parameters.AddWithValue(actor.SessionId);
            return await cmd.ExecuteNonQueryAsync(ct) == 1;
        }
    }
}
