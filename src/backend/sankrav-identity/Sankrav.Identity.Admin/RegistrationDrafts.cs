using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Admin;

internal sealed record RegistrationCandidate(
    Guid OperationId, long BaseRevision, ClientRegistrationSpec Registration, string Reason);
internal sealed record RegistrationReview(Guid OperationId, string Reason);

internal static class RegistrationDrafts
{
    internal static void Map(RouteGroupBuilder api)
    {
        api.MapPost("/registration-drafts", ProposeAsync).RequireGrant("applications.manage");
        api.MapGet("/registration-drafts", ListAsync).RequireGrant("applications.read");
        api.MapGet("/applications/{clientId}/revisions", RegistrationHistory.ListAsync).RequireGrant("applications.read");
        api.MapPost("/registration-drafts/{id:guid}/approve", ApproveAsync).RequireGrant("applications.approve");
    }

    private static async Task<IResult> ProposeAsync(RegistrationCandidate input, OperatorContext actor,
        NpgsqlDataSource db, IConfiguration config, TimeProvider clock, CancellationToken ct)
    {
        if (input.OperationId == Guid.Empty || input.BaseRevision < 0 || !OperatorContext.ValidReason(input.Reason)
            || !ValidCandidate(input.Registration) || !actor.CanAccessProduct(input.Registration.Product))
        {
            return Results.BadRequest();
        }

        var now = clock.GetUtcNow();
        var candidate = input.Registration with { Disabled = true, UpdatedBy = actor.Name };
        var registration = ClientRegistration.Create(candidate, now);
        if (registration.IsError || !RegistrationDestinations.Allowed(registration.Value, config))
        {
            return Results.UnprocessableEntity(new { code = "registration_invalid_or_destination_unreviewed" });
        }

        await using var connection = await db.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(connection, "applications.manage", ct))
        {
            return Results.StatusCode(403);
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO public.identity_registration_drafts
              (id,client_id,product,base_revision,candidate,proposer,reason,recorded_at,proposer_version)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(registration.Value.ClientId);
        cmd.Parameters.AddWithValue(registration.Value.Product);
        cmd.Parameters.AddWithValue(input.BaseRevision);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Jsonb, JsonSerializer.Serialize(candidate));
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(input.Reason.Trim());
        cmd.Parameters.AddWithValue(now);
        cmd.Parameters.AddWithValue(actor.Version);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            cmd.CommandText = """
                SELECT 1 FROM public.identity_registration_drafts
                WHERE id=$1 AND client_id=$2 AND product=$3 AND base_revision=$4
                  AND candidate=$5 AND proposer=$6 AND reason=$7 AND proposer_version=$9
                """;
            return await cmd.ExecuteScalarAsync(ct) is null
                ? Results.Conflict() : Results.Ok(new { id = input.OperationId });
        }

        await OperatorAudit.WriteAsync(connection, actor.Name, "applications.propose", registration.Value.ClientId, ct);
        await transaction.CommitAsync(ct);
        return Results.Created($"/admin/v1/registration-drafts/{input.OperationId}", new { id = input.OperationId });
    }

    private static bool ValidCandidate(ClientRegistrationSpec? candidate)
    {
        if (candidate is null || !Guid.TryParse(candidate.ApplicationId, out _)
            || !SafeScope(candidate.Product) || !SafeScope(candidate.Environment))
        {
            return false;
        }

        IReadOnlyList<string>?[] arrays = [candidate.Scopes, candidate.KeyReferences, candidate.RedirectUris, candidate.LogoutUris];
        return arrays.All(items => items is { Count: > 0 and <= 10 }
            && items.All(item => !string.IsNullOrWhiteSpace(item) && !item.Any(char.IsControl)));
    }

    private static bool SafeScope(string? value) =>
        value is { Length: > 0 and <= 128 } && value.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '-');

    private static async Task<IResult> ListAsync(OperatorContext actor, NpgsqlDataSource db, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT d.id,d.client_id,d.product,d.base_revision,d.candidate,d.recorded_at,d.approved_at,d.published_at,v.verified_at
            FROM public.identity_registration_drafts d
            LEFT JOIN public.identity_registration_verifications v ON v.draft_id=d.id
            WHERE $1 OR d.product=ANY($2)
            ORDER BY d.recorded_at DESC,d.id LIMIT 100
            """);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var items = new List<object>();
        while (await reader.ReadAsync(ct))
        {
            var json = reader.GetString(4);
            using var candidate = JsonDocument.Parse(json);
            items.Add(new
            {
                id = reader.GetGuid(0),
                clientId = reader.GetString(1),
                product = reader.GetString(2),
                baseRevision = reader.GetInt64(3),
                registration = candidate.RootElement.Clone(),
                candidateDigest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))),
                recordedAt = reader.GetDateTime(5),
                approved = !reader.IsDBNull(6),
                published = !reader.IsDBNull(7),
                verifiedAt = reader.IsDBNull(8) ? (DateTime?)null : reader.GetDateTime(8),
            });
        }
        return Results.Ok(new { items });
    }

    private static async Task<IResult> ApproveAsync(Guid id, RegistrationReview input, OperatorContext actor,
        NpgsqlDataSource db, TimeProvider clock, CancellationToken ct)
    {
        if (input.OperationId == Guid.Empty || !OperatorContext.ValidReason(input.Reason))
        {
            return Results.BadRequest();
        }

        await using var connection = await db.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        var prior = await ReadApprovalReceiptAsync(connection, id, input, actor, ct);
        if (prior.HasValue)
        {
            if (!await actor.LockGrantAsync(connection, "applications.approve", ct))
            {
                return Results.StatusCode(403);
            }
            return prior.Value ? Results.Ok(new { id }) : Results.Conflict();
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = LockApprovalActorsSql;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(actor.Version);
        if (await cmd.ExecuteScalarAsync(ct) is not long count || count != 2)
        {
            return Results.Conflict();
        }

        if (!await actor.LockProofAsync(connection, "applications.approve", input.OperationId, $"{id:D}|{input.Reason.Trim()}", ct))
        {
            return Results.StatusCode(403);
        }

        cmd.Parameters.Clear();
        cmd.CommandText = """
            UPDATE public.identity_registration_drafts
            SET approver=$1,approved_at=$2,approval_operation=$3,approval_reason=$4,approver_version=$8
            WHERE id=$5 AND proposer<>$1 AND approved_at IS NULL AND published_at IS NULL
              AND ($6 OR product=ANY($7))
            """;
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(clock.GetUtcNow());
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(input.Reason.Trim());
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        cmd.Parameters.AddWithValue(actor.Version);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }

        await OperatorAudit.WriteAsync(connection, actor.Name, "applications.approve", id.ToString("D"), ct);
        await transaction.CommitAsync(ct);
        return Results.Ok(new { id });
    }
    private const string LockApprovalActorsSql = """
        SELECT count(*) FROM (
          SELECT o.id FROM admin.operator_account o
          JOIN public.identity_registration_drafts d ON d.id=$1
          WHERE d.proposer<>$2 AND o.state='active'
            AND ('*'=ANY(o.product_scopes) OR d.product=ANY(o.product_scopes))
            AND ((o.id=d.proposer AND o.version=d.proposer_version AND 'applications.manage'=ANY(o.grants))
              OR (o.id=$2 AND o.version=$3 AND 'applications.approve'=ANY(o.grants)))
          ORDER BY o.id FOR SHARE OF o
        ) actors
        """;

    private static async Task<bool?> ReadApprovalReceiptAsync(
        NpgsqlConnection connection, Guid id, RegistrationReview input, OperatorContext actor, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT id=$1 AND approver=$2 AND approval_reason=$3 AND ($4 OR product=ANY($5))
            FROM public.identity_registration_drafts WHERE approval_operation=$6
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(input.Reason.Trim());
        cmd.Parameters.AddWithValue(actor.Global);
        cmd.Parameters.AddWithValue(actor.ProductScopes);
        cmd.Parameters.AddWithValue(input.OperationId);
        return await cmd.ExecuteScalarAsync(ct) as bool?;
    }
}
