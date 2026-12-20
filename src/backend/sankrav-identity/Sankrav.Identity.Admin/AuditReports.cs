using System.Globalization;
using System.Text;
using System.Text.Json;
using Npgsql;

namespace Sankrav.Identity.Admin;

internal sealed record AuditFilter(DateTimeOffset From, DateTimeOffset Until, string? Operator = null, string? Action = null,
    string? Outcome = null, Guid? Correlation = null, string? Product = null, Guid? Target = null);
internal sealed record AuditRequest(AuditFilter Filter, long? Before = null, string? Reason = null);

internal static class AuditReports
{
    private const string Read = "audit.read";
    private const string Export = "audit.export";
    private const int Chunk = 200;
    private sealed record Line(long Position, Guid Id, DateTime Recorded, string Operator, string Action, string Outcome);

    internal static void Map(RouteGroupBuilder api)
    {
        api.MapPost("/audit/search", SearchAsync).RequireGrant(Read);
        api.MapPost("/audit/exports", RequestAsync).RequireGrant(Export);
        api.MapGet("/audit/exports/{id:guid}", DownloadAsync).RequireGrant(Export);
    }

    private static bool Valid(AuditFilter f) =>
        f.Until > f.From && f.Until - f.From <= TimeSpan.FromDays(31) && f.Operator is not { Length: > 50 }
        && f.Action is not { Length: > 80 } && f.Product is not { Length: > 128 }
        && f.Outcome is null or "recorded" or "denied" or "legacy";

    private static async Task<IResult> SearchAsync(AuditRequest input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!Valid(input.Filter) || input.Before <= 0)
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!actor.Global || !await actor.LockGrantAsync(conn, Read, ct))
        {
            return Results.StatusCode(403);
        }
        var rows = await FetchAsync(conn, input.Filter, input.Before ?? long.MaxValue, 51, ct);
        await OperatorAudit.WriteAsync(conn, actor.Name, "audit.search", Scope(input.Filter), ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { items = rows.Take(50), next = rows.Count == 51 ? rows[49].Position : (long?)null });
    }

    private static string Scope(AuditFilter filter) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(filter)));

    private static async Task<IResult> RequestAsync(AuditRequest input, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        if (!Valid(input.Filter) || input.Reason is not ("incident" or "compliance" or "access_review"))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!actor.Global || !actor.Grants.Contains(Read) || !await actor.LockGrantAsync(conn, Export, ct))
        {
            return Results.StatusCode(403);
        }
        var id = Guid.NewGuid();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.audit_export(id,actor,version,filters,ceiling,expires,reason)
            SELECT $1,$2,$3,$4::jsonb,coalesce(max(position),0)+1,clock_timestamp()+interval '5 minutes',$5 FROM admin.audit
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(JsonSerializer.Serialize(input.Filter));
        cmd.Parameters.AddWithValue(input.Reason);
        await cmd.ExecuteNonQueryAsync(ct);
        await OperatorAudit.WriteAsync(conn, actor.Name, "audit.export", $"{id} {input.Reason} {Scope(input.Filter)}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { id });
    }

    private static async Task DownloadAsync(Guid id, HttpContext ctx, OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        var response = ctx.Response;
        var cursor = long.MaxValue;
        while (true)
        {
            List<Line> page;
            await using (var conn = await db.OpenConnectionAsync(ct))
            {
                await using var tx = await conn.BeginTransactionAsync(ct);
                if (!actor.Global || !actor.Grants.Contains(Read) || !await actor.LockGrantAsync(conn, Export, ct))
                {
                    Refuse(ctx);
                    return;
                }
                await using var cmd = conn.CreateCommand();
                cmd.CommandText = """
                    SELECT filters::text,ceiling FROM admin.audit_export
                    WHERE id=$1 AND actor=$2 AND version=$3 AND expires>clock_timestamp()
                    """;
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(actor.Id);
                cmd.Parameters.AddWithValue(actor.Version);
                AuditFilter filter;
                await using (var reader = await cmd.ExecuteReaderAsync(ct))
                {
                    if (!await reader.ReadAsync(ct))
                    {
                        Refuse(ctx);
                        return;
                    }
                    filter = JsonSerializer.Deserialize<AuditFilter>(reader.GetString(0))!;
                    cursor = Math.Min(cursor, reader.GetInt64(1));
                }
                page = await FetchAsync(conn, filter, cursor, Chunk, ct);
                var action = page.Count == Chunk ? "audit.chunk" : "audit.final_chunk";
                await OperatorAudit.WriteAsync(conn, actor.Name, action, $"{id} {cursor} {page.Count}", ct);
                await tx.CommitAsync(ct);
            }
            if (!response.HasStarted)
            {
                response.ContentType = "text/csv; charset=utf-8";
                response.Headers.ContentDisposition = "attachment; filename=operator-audit.csv";
                await response.WriteAsync("\uFEFFPosition,Reference,Recorded UTC,Operator,Action,Outcome\r\n", ct);
            }
            var csv = new StringBuilder();
            foreach (var row in page)
            {
                csv.Append(CultureInfo.InvariantCulture, $"{row.Position},{row.Id},{row.Recorded:O},");
                csv.Append(Cell(row.Operator)).Append(',').Append(Cell(row.Action)).Append(',').Append(Cell(row.Outcome)).Append("\r\n");
            }
            await response.WriteAsync(csv.ToString(), ct);
            if (page.Count < Chunk)
            {
                return;
            }
            cursor = page[^1].Position;
        }
    }

    private static void Refuse(HttpContext ctx)
    {
        if (ctx.Response.HasStarted)
        {
            ctx.Abort();
            return;
        }
        ctx.Response.StatusCode = 404;
    }

    internal static string Cell(string value)
    {
        var text = value.Replace("\"", "\"\"", StringComparison.Ordinal).Replace('\r', ' ').Replace('\n', ' ');
        return "\"'" + text + "\"";
    }

    private static async Task<List<Line>> FetchAsync(
        NpgsqlConnection conn, AuditFilter filter, long cursor, int limit, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT position,id,recorded,operator_name,action,outcome FROM admin.audit a
            WHERE position<$1 AND recorded>=$2 AND recorded<$3
              AND ($4='' OR operator_name=$4) AND ($5='' OR action=$5) AND ($6='' OR outcome=$6)
              AND ($7='' OR id::text=$7 OR $7=ANY(string_to_array(detail,' ')))
              AND ($8='' OR $8=ANY(string_to_array(detail,' ')))
              AND ($9='' OR EXISTS (SELECT 1 FROM admin.session_decision d
                   WHERE d.operator_id=a.actor_id AND d.operation::text=split_part(a.detail,' ',2) AND $9=ANY(d.products)))
            ORDER BY position DESC LIMIT $10
            """;
        cmd.Parameters.AddWithValue(cursor);
        cmd.Parameters.AddWithValue(filter.From.ToUniversalTime());
        cmd.Parameters.AddWithValue(filter.Until.ToUniversalTime());
        cmd.Parameters.AddWithValue(filter.Operator ?? "");
        cmd.Parameters.AddWithValue(filter.Action ?? "");
        cmd.Parameters.AddWithValue(filter.Outcome ?? "");
        cmd.Parameters.AddWithValue(filter.Correlation?.ToString() ?? "");
        cmd.Parameters.AddWithValue(filter.Target?.ToString() ?? "");
        cmd.Parameters.AddWithValue(filter.Product ?? "");
        cmd.Parameters.AddWithValue(limit);
        var result = new List<Line>(limit);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            result.Add(new(reader.GetInt64(0), reader.GetGuid(1), reader.GetDateTime(2),
                reader.GetString(3), reader.GetString(4), reader.GetString(5)));
        }
        return result;
    }
}
