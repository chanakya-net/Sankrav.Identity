using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Admin;

internal sealed record StartSetup(Guid OperationId, bool NewProduct, string Product, string ClientId, long? SourceRevision);
internal sealed record SaveSetup(Guid OperationId, long Version, int Step, SetupFields Fields);
internal sealed record SubmitSetup(Guid OperationId, long Version, Guid DestinationVersion, string Reason);
internal sealed record DiscardSetup(Guid OperationId, long Version);

internal sealed class ApplicationSetups(
    NpgsqlDataSource db, OperatorContext actor, SetupQueries queries, TimeProvider clock)
{
    private const string Manage = "applications.manage";

    internal static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/application-setups", (SetupQueries q, CancellationToken ct) => q.IndexAsync(ct))
            .RequireGrant("applications.read", true);
        api.MapGet("/application-setups/{id:guid}", (Guid id, SetupQueries q, CancellationToken ct) => q.ReadAsync(id, ct))
            .RequireGrant("applications.read", true);
        api.MapGet("/application-operations/{id:guid}", (Guid id, SetupQueries q, CancellationToken ct) => q.OperationAsync(id, ct))
            .RequireGrant("applications.read", true);
        api.MapPost("/application-setups", (StartSetup input, ApplicationSetups service, CancellationToken ct) =>
            service.StartAsync(input, ct)).RequireGrant(Manage, true);
        api.MapPatch("/application-setups/{id:guid}", (Guid id, SaveSetup input, ApplicationSetups service, CancellationToken ct) =>
            service.EditAsync(id, input.OperationId, input.Version, input, ct)).RequireGrant(Manage, true);
        api.MapPost("/application-setups/{id:guid}/discard",
            (Guid id, DiscardSetup input, ApplicationSetups service, CancellationToken ct) =>
            service.EditAsync(id, input.OperationId, input.Version, null, ct)).RequireGrant(Manage, true);
        api.MapPost("/application-setups/{id:guid}/submit", (Guid id, SubmitSetup input, ApplicationSetups service, CancellationToken ct) =>
            service.SubmitAsync(id, input, ct)).RequireGrant(Manage, true);
    }

    private async Task<IResult> StartAsync(StartSetup input, CancellationToken ct)
    {
        if (input.OperationId == Guid.Empty || input.SourceRevision is < 1
            || input.NewProduct && (input.Product != "" || input.ClientId != "")
            || input.SourceRevision.HasValue && input.ClientId == "")
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, Manage, ct) || (input.NewProduct ? !actor.Global : !actor.CanAccessProduct(input.Product)))
        {
            return Results.StatusCode(403);
        }
        var replay = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "setup", JsonSerializer.Serialize(input), ct);
        if (replay is not null)
        {
            return replay;
        }
        var fields = new SetupFields();
        var application = Guid.NewGuid();
        CurrentClient? current = null;
        if (!input.NewProduct)
        {
            if (input.Product.Length == 0 ||
                (await queries.ProductsAsync(conn, input.Product, ct)).SingleOrDefault() is not { } product)
            {
                return Results.NotFound();
            }
            fields = SiblingDefaults(product, application);
            if (input.ClientId != "")
            {
                current = await queries.CurrentAsync(conn, input.ClientId, ct);
                if (current is null || current.Product != input.Product ||
                    await RevisionAsync(conn, current, input.SourceRevision, ct) is not { } source)
                {
                    return Results.NotFound();
                }
                application = Guid.Parse(source.Registration.ApplicationId);
                fields = input.SourceRevision.GetValueOrDefault(current.Revision) == current.Revision
                    ? current.Fields : SetupFields.From(source) with
                    {
                        InvitationDays = current.InvitationDays,
                        Receiver = current.Fields.Receiver,
                        EventPath = current.Fields.EventPath,
                        EventConfirmation = current.Fields.EventConfirmation
                    };
            }
        }

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO public.identity_application_setups
              (id,creator,product,new_product,client_id,application_id,fields,step,base_revision,updated_at,original_version)
            VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10)
            ON CONFLICT DO NOTHING
            """;
        cmd.Parameters.AddWithValue(input.OperationId);
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(input.Product);
        cmd.Parameters.AddWithValue(input.NewProduct);
        cmd.Parameters.AddWithValue(fields.ClientId);
        cmd.Parameters.AddWithValue(application);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Jsonb, JsonSerializer.Serialize(fields));
        cmd.Parameters.AddWithValue(current?.Revision ?? 0L);
        cmd.Parameters.AddWithValue(clock.GetUtcNow());
        cmd.Parameters.AddWithValue(NpgsqlDbType.Text, (object?)current?.Version ?? DBNull.Value);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "applications.start", input.OperationId.ToString("D"), ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private SetupFields SiblingDefaults(ProductPolicy product, Guid application)
    {
        var events = new Uri(product.EventEndpoint);
        return new()
        {
            Product = product.Product,
            ClientId = $"{product.Product}-web-{application.ToString("N")[..6]}-{queries.EnvironmentName}",

            Workload = product.Workload,
            Receiver = events.GetLeftPart(UriPartial.Authority),
            EventPath = events.AbsolutePath,
            EventConfirmation = product.EventConfirmation
        };
    }

    private static async Task<PublishingCandidate?> RevisionAsync(
        NpgsqlConnection conn, CurrentClient current, long? source, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT candidate FROM public.identity_registration_drafts
            WHERE client_id=$1 AND base_revision=$2
              AND (state='live' OR (state='held' AND base_revision=$3)) AND generation IS NOT NULL AND cancelled_at IS NULL
            """;
        cmd.Parameters.AddWithValue(current.ClientId);
        cmd.Parameters.AddWithValue((source ?? current.Revision) - 1);
        cmd.Parameters.AddWithValue(current.Revision - 1);
        return await cmd.ExecuteScalarAsync(ct) is string json ? JsonSerializer.Deserialize<PublishingCandidate>(json) : null;
    }

    private async Task<IResult> EditAsync(Guid id, Guid operation, long version, SaveSetup? input, CancellationToken ct)
    {
        if (operation == Guid.Empty || input is not null && (input.Step is < 1 or > 6 || !RegistrationDestinations.Safe(input.Fields)))
        {
            return Results.BadRequest();
        }
        var action = input is null ? "discard" : "save";
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, Manage, ct))
        {
            return Results.StatusCode(403);
        }
        var intent = JsonSerializer.Serialize(new { id, version, input });
        var replay = await OperatorReceipt.ReserveAsync(conn, actor, operation, action, intent, ct);
        if (replay is not null)
        {
            return replay;
        }
        var setup = await queries.LockSetupAsync(conn, id, ct);
        if (setup is null || setup.Creator != actor.Id)
        {
            return Results.NotFound();
        }
        var fields = input?.Fields ?? setup.Fields;
        if (setup.Version != version || setup.DraftId is not null || setup.Closed
            || !setup.NewProduct && fields.Product != setup.Fields.Product
            || setup.BaseRevision > 0 && fields.ClientId != setup.Fields.ClientId)
        {
            return Results.Conflict();
        }
        if (input is not null && await ConflictsAsync(conn, setup, fields, ct))
        {
            return Results.UnprocessableEntity(new { field = "collision" });
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE public.identity_application_setups
            SET version=version+1,product=$2,client_id=$3,fields=$4,step=$5,updated_at=$6,discarded=$7
            WHERE id=$1
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(fields.Product);
        cmd.Parameters.AddWithValue(fields.ClientId);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Jsonb, JsonSerializer.Serialize(fields));
        cmd.Parameters.AddWithValue(input?.Step ?? setup.Step);
        cmd.Parameters.AddWithValue(clock.GetUtcNow());
        cmd.Parameters.AddWithValue(input is null);
        try
        {
            await cmd.ExecuteNonQueryAsync(ct);
        }
        catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return Results.UnprocessableEntity(new { field = "collision" });
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "applications." + action, $"{id:D} · {operation:D} · {version + 1}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { operationId = operation });
    }

    private static async Task<bool> ConflictsAsync(NpgsqlConnection conn, Setup setup, SetupFields fields, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM public.identity_client_registrations WHERE ($1 AND product=$2) OR ($3 AND client_id=$4)
            LIMIT 1
            """;
        cmd.Parameters.AddWithValue(setup.NewProduct);
        cmd.Parameters.AddWithValue(fields.Product);
        cmd.Parameters.AddWithValue(setup.BaseRevision == 0);
        cmd.Parameters.AddWithValue(fields.ClientId);
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }

    private async Task<IResult> SubmitAsync(Guid id, SubmitSetup input, CancellationToken ct)
    {
        if (input.OperationId == Guid.Empty || !OperatorContext.ValidReason(input.Reason))
        {
            return Results.BadRequest();
        }
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        if (!await actor.LockGrantAsync(conn, Manage, ct))
        {
            return Results.StatusCode(403);
        }
        var intent = JsonSerializer.Serialize(new { id, input });
        var replay = await OperatorReceipt.ReserveAsync(conn, actor, input.OperationId, "submit", intent, ct);
        if (replay is not null)
        {
            return replay;
        }
        var setup = await queries.LockSetupAsync(conn, id, ct);
        if (setup is null || setup.Creator != actor.Id)
        {
            return Results.NotFound();
        }
        var fields = setup.Fields;
        if (!CanSubmit(setup, input.Version) || await ConflictsAsync(conn, setup, fields, ct))
        {
            return Results.Conflict();
        }
        var now = clock.GetUtcNow();
        var target = (await queries.DirectoryAsync(conn, now, ct)).SingleOrDefault(d => d.Workload == fields.Workload);
        if (RegistrationDestinations.Validate(fields, target) is string field)
        {
            return Results.UnprocessableEntity(new { field });
        }
        if (target is null || target.Version != input.DestinationVersion || string.IsNullOrWhiteSpace(queries.Issuer))
        {
            return Results.UnprocessableEntity(new { field = "workload" });
        }
        var policy = (await queries.ProductsAsync(conn, fields.Product, ct)).SingleOrDefault();
        if (setup.NewProduct && (await queries.ProductsAsync(conn, "", ct)).Any(p => p.Workload == fields.Workload))
        {
            return Results.UnprocessableEntity(new { field = "policy" });
        }
        if (policy is null != setup.NewProduct || policy is not null && !Compatible(policy, fields, target))
        {
            return Results.UnprocessableEntity(new { field = "policy" });
        }
        var current = await queries.CurrentAsync(conn, fields.ClientId, ct);
        if (Stale(setup, current))
        {
            return Results.UnprocessableEntity(new { field = "stale" });
        }
        var spec = fields.Registration(setup.ApplicationId, queries.EnvironmentName, actor.Name, target.Owner);
        if (ClientRegistration.Create(spec, now, fields.InvitationDays).IsError)
        {
            return Results.UnprocessableEntity(new { field = "displayName" });
        }
        var candidate = new PublishingCandidate(spec, queries.Issuer, target.Workload, target.Version, fields.Invitations,
            fields.InvitationDays, fields.BoundEnrollment, fields.SignInAfterSetup, fields.EventConfirmation,
            current?.Version, policy?.Generation ?? 0, actor.Version, setup.BaseRevision, input.Reason.Trim(), target.Evidence);
        if (!await FreezeAsync(conn, setup, input.OperationId, candidate, now, ct))
        {
            return Results.Conflict();
        }
        await OperatorAudit.WriteAsync(conn, actor.Name, "applications.submit", $"{id:D} · {input.OperationId:D} · {candidate.Reason}", ct);
        await tx.CommitAsync(ct);
        return Results.Ok(new { input.OperationId });
    }

    private static bool CanSubmit(Setup setup, long version) =>
        setup.DraftId is null && !setup.Closed && setup.Version == version;

    private static bool Stale(Setup setup, CurrentClient? current) =>
        current?.Version != setup.OriginalVersion || (current?.Revision ?? 0) != setup.BaseRevision;

    private bool Compatible(ProductPolicy policy, SetupFields fields, Destination target) =>
        policy.Owner == target.Owner && policy.Workload == fields.Workload
        && (policy.EventConfirmation == fields.EventConfirmation || actor.Global)
        && (policy.EventEndpoint == fields.Receiver + fields.EventPath || actor.Global);

    private async Task<bool> FreezeAsync(
        NpgsqlConnection conn, Setup setup, Guid draft, PublishingCandidate candidate, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH frozen AS (
              INSERT INTO public.identity_registration_drafts
                (id,client_id,product,base_revision,candidate,proposer,reason,recorded_at,proposer_version,setup_id,digest)
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
              ON CONFLICT DO NOTHING RETURNING id
            )
            UPDATE public.identity_application_setups SET draft_id=frozen.id,version=version+1,updated_at=$8,feedback=NULL
              FROM frozen WHERE identity_application_setups.id=$10
            """;
        cmd.Parameters.AddWithValue(draft);
        cmd.Parameters.AddWithValue(setup.Fields.ClientId);
        cmd.Parameters.AddWithValue(setup.Fields.Product);
        cmd.Parameters.AddWithValue(setup.BaseRevision);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Jsonb, JsonSerializer.Serialize(candidate));
        cmd.Parameters.AddWithValue(actor.Id);
        cmd.Parameters.AddWithValue(candidate.Reason);
        cmd.Parameters.AddWithValue(now);
        cmd.Parameters.AddWithValue(actor.Version);
        cmd.Parameters.AddWithValue(setup.Id);
        cmd.Parameters.AddWithValue(candidate.Digest());
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }
}
