using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Infrastructure.Cases;

namespace Sankrav.Identity.Admin;

internal sealed record CustodyChange(Guid OperationId, long Version, string Action, string Reference, Guid? Destination = null)
{
    internal string Intent(Guid id) => OperatorContext.CommandIntent(
        "case-custody", id.ToString("D"), Version.ToString(CultureInfo.InvariantCulture), Action, Reference, Destination?.ToString("D"));

    internal bool Valid(bool opening)
    {
        if (OperationId == Guid.Empty || Version < 1 || string.IsNullOrEmpty(Reference))
        {
            return false;
        }
        if (opening)
        {
            return Action == "closure" && Destination == null && Reference.Length is >= 4 and <= 120
                && Reference.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')
                && (!Guid.TryParse(Reference, out var parsed) || parsed != Guid.Empty);
        }
        return Guid.TryParseExact(Reference, "D", out var reference) && reference != Guid.Empty
            && Action is "identity" or "retention" or "product" or "delivered" or "failed" or "authorize"
            && (Action is "delivered" or "failed" ? Destination.HasValue && Destination != Guid.Empty : Destination == null);
    }
}

internal static class CaseCustody
{
    internal static void Map(RouteGroupBuilder api)
    {
        api.MapPost("/users/{id:guid}/deletion-review", (Guid id, CustodyChange change, HttpContext http, OperatorContext actor) =>
            ApplyAsync(id, change, http, actor, true)).RequireGrant("users.close");
        api.MapPost("/cases/{id:guid}/attest", (Guid id, CustodyChange change, HttpContext http, OperatorContext actor) =>
            ApplyAsync(id, change, http, actor, false)).RequireGrant("cases.attest");
    }

    private static async Task<IResult> ApplyAsync(Guid id, CustodyChange input, HttpContext http, OperatorContext actor, bool opening)
    {
        if (!actor.Global || !actor.Grants.Contains("cases.read") || opening && !actor.Grants.Contains("users.read"))
        {
            return Results.StatusCode(403);
        }
        if (id == Guid.Empty || !input.Valid(opening))
        {
            return Results.BadRequest();
        }
        var db = http.RequestServices.GetKeyedService<NpgsqlDataSource>("case-custody");
        if (db == null)
        {
            return Results.StatusCode(503);
        }
        var grant = opening ? "users.close" : "cases.attest";
        var ct = http.RequestAborted;
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, grant, ct))
        {
            return Results.StatusCode(403);
        }
        var intent = input.Intent(id);
        var receipt = await CaseReceipts.LockAndReadAsync(conn, actor.Id, input.OperationId, intent, ct);
        if (receipt != null)
        {
            return receipt;
        }
        if (!await actor.LockProofAsync(conn, grant, input.OperationId, intent, ct))
        {
            return Results.StatusCode(403);
        }
        var caseId = opening ? ClosureId(id, input.Reference) : id;
        var version = opening ? 1 : input.Version;
        if (opening)
        {
            var now = http.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
            if (!await LockAndOpenAsync(conn, id, caseId, input.Version, now, ct))
            {
                return Results.Conflict();
            }
        }
        else if (!await LockAndAttestAsync(conn, actor.Id, caseId, input, ct))
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "case.attest." + input.Action, caseId.ToString("D"), ct);
        await CaseReceipts.RecordVersionAsync(conn, actor.Id, caseId, (input.OperationId, version), intent, ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { id = caseId, version });
    }

    // Match the existing event contract for opaque external support references.
    private static Guid ClosureId(Guid actor, string reference) =>
        Guid.TryParseExact(reference, "D", out var id) ? id
            : new Guid(SHA256.HashData(Encoding.UTF8.GetBytes($"closure:{actor:D}:{reference}")).AsSpan(0, 16));

    private static async Task<bool> LockAndOpenAsync(
        NpgsqlConnection conn, Guid account, Guid caseId, long revision, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM public."AspNetUsers" WHERE "Id"=$1 AND security_revision=$2
              AND "Status" IN ('active','disabled') FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(account);
        cmd.Parameters.AddWithValue(revision);
        if (await cmd.ExecuteScalarAsync(ct) == null)
        {
            return false;
        }
        cmd.Parameters.AddWithValue(now);
        cmd.CommandText = """
            UPDATE public.identity_cases SET state='withdrawn',version=version+1,updated_at=$3
            WHERE actor=$1 AND security_revision<>$2 AND kind='closure' AND state IN ('pending','review','blocked','approved')
            """;
        await cmd.ExecuteNonQueryAsync(ct);
        cmd.CommandText = """
            INSERT INTO public.identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
            VALUES ($4,$1,'closure','pending',$2,$3,$3) ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(caseId);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return false;
        }
        await CustomerCases.RecordDependenciesAsync(conn, account, caseId, now, null, ct);
        return true;
    }

    private static async Task<bool> LockAndAttestAsync(
        NpgsqlConnection conn, Guid actor, Guid id, CustodyChange input, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM public."AspNetUsers" u JOIN public.identity_cases c ON c.actor=u."Id"
            WHERE c.id=$1 AND c.security_revision=u.security_revision AND u."Status" IN ('active','disabled') FOR UPDATE OF u
            """;
        cmd.Parameters.AddWithValue(id);
        if (await cmd.ExecuteScalarAsync(ct) == null)
        {
            return false;
        }
        cmd.Parameters.AddWithValue(input.Version);
        cmd.CommandText = "SELECT 1 FROM public.identity_cases WHERE id=$1 AND version=$2 FOR UPDATE";
        if (await cmd.ExecuteScalarAsync(ct) == null)
        {
            return false;
        }
        cmd.Parameters.AddWithValue(actor);
        cmd.CommandText = """
            SELECT 1 FROM public.identity_cases c WHERE c.id=$1 AND c.version=$2 AND c.assigned_to IS DISTINCT FROM $3
              AND NOT EXISTS (SELECT FROM public.identity_case_proposals WHERE case_id=$1 AND proposer=$3)
              AND NOT EXISTS (SELECT FROM public.identity_case_decisions WHERE case_id=$1 AND approver=$3)
            """;
        if (await cmd.ExecuteScalarAsync(ct) == null)
        {
            return false;
        }
        cmd.Parameters.Clear();
        cmd.CommandText = input.Action switch
        {
            "authorize" => AuthorizationSql,
            "failed" or "delivered" => NoticeSql,
            _ => EvidenceSql
        };
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(input.Version);
        cmd.Parameters.AddWithValue(Guid.Parse(input.Reference));
        cmd.Parameters.AddWithValue(input.Action);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Uuid, (object?)input.Destination ?? DBNull.Value);
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(actor);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    private const string LogSql = """
        INSERT INTO admin.case_custody_log(operation_id,case_id,actor_id,action,reference)
        SELECT $6,$1,$7,$4,$3 FROM changed ON CONFLICT DO NOTHING
        """;

    private const string EvidenceSql = """
        WITH changed AS (
            INSERT INTO public.identity_case_evidence(case_id,reference,category,recorded)
            SELECT id,$3,$4,clock_timestamp() FROM public.identity_cases
            WHERE id=$1 AND version=$2 AND state IN ('pending','review','blocked')
              AND ($4='product' OR (kind='lost_factor' AND $4='identity') OR (kind='closure' AND $4='retention'))
            ON CONFLICT DO NOTHING RETURNING case_id
        )
        """ + " " + LogSql;

    private const string ApprovedSql = """
        WITH approved AS (
            SELECT c.* FROM public.identity_cases c JOIN public.identity_case_decisions d ON d.case_id=c.id AND d.version=c.version-1
            WHERE c.id=$1 AND c.version=$2 AND c.state='approved' AND d.decision='approve'
        ), changed AS (
        """;

    private const string NoticeSql = ApprovedSql + " " + """
            UPDATE public.identity_case_notices n SET attempt_count=attempt_count+1,last_attempt=statement_timestamp(),
                evidence_ref=CASE WHEN $4='delivered' THEN $3::uuid END,
                evidence_at=CASE WHEN $4='delivered' THEN statement_timestamp() END,
                due_at=CASE WHEN $4='delivered' THEN statement_timestamp()+interval '24 hours' END
            FROM approved c JOIN public.account_contact x ON x.actor=c.actor AND x.state='verified' AND x.purpose='login'
            WHERE n.case_id=c.id AND n.version=c.version-1 AND n.destination=$5 AND x.id=n.destination
              AND n.contact_revision=x.revision AND n.purpose=c.kind AND n.evidence_at IS NULL
              AND NOT EXISTS (SELECT FROM public.identity_case_notices WHERE evidence_ref=$3)
            RETURNING n.case_id
        )
        """ + " " + LogSql;

    private const string AuthorizationSql = ApprovedSql + " " + """
            INSERT INTO public.identity_case_authorizations(case_id,version,evidence_ref,authorized_at,expires_at)
            SELECT c.id,c.version-1,$3,statement_timestamp(),statement_timestamp()+interval '48 hours'
            FROM approved c JOIN public.identity_case_evidence e ON e.case_id=c.id AND e.reference=$3
            JOIN public.identity_case_proposals p ON p.case_id=c.id AND p.version=c.version-1 AND e.recorded<=p.recorded
            WHERE e.category=CASE WHEN c.kind='closure' THEN 'retention' ELSE 'identity' END
              AND NOT EXISTS (SELECT FROM public.identity_case_dependencies WHERE case_id=c.id AND status<>'Ready')
              AND EXISTS (SELECT FROM public.account_contact WHERE actor=c.actor AND state='verified' AND purpose='login')
              AND NOT EXISTS (SELECT FROM public.account_contact x WHERE x.actor=c.actor AND x.state='verified' AND x.purpose='login'
                AND NOT EXISTS (SELECT FROM public.identity_case_notices n WHERE n.case_id=c.id AND n.version=c.version-1
                  AND n.purpose=c.kind AND n.destination=x.id AND n.contact_revision=x.revision AND n.evidence_at IS NOT NULL))
            ON CONFLICT DO NOTHING RETURNING case_id
        )
        """ + " " + LogSql;
}
