using ErrorOr;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class SignalStore(
    NpgsqlDataSource database,
    TimeProvider clock) : ISignalService
{
    // Exactly 1 round trip for every signal outcome (new, idempotent retry, conflict, not linked).
    internal const string ProcessSignalSql = """
        WITH existing_receipt AS (
          SELECT product, signal_id, actor, signal_type, case_id, review_status
          FROM public.identity_signal_receipts
          WHERE product = @product AND signal_id = @signal_id
        ), receipt_match AS (
          SELECT
            EXISTS(SELECT 1 FROM existing_receipt) AS existed,
            EXISTS(
              SELECT 1 FROM existing_receipt er
              WHERE er.actor = @actor
                AND er.signal_type = @signal_type
                AND er.case_id IS NOT DISTINCT FROM @case_id
                AND er.review_status IS NOT DISTINCT FROM @review_status
            ) AS matches
        ), subject AS (
          SELECT u."Id" AS actor, u."Status" AS status, u.security_revision
          FROM public."AspNetUsers" u
          CROSS JOIN receipt_match rm
          WHERE NOT rm.existed AND u."Id" = @actor
          FOR UPDATE OF u
        ), current_link AS (
          SELECT l.product, l.actor, l.state, l.protected_history
          FROM public.identity_product_links l
          JOIN subject s ON l.actor = s.actor
          WHERE l.product = @product
          FOR UPDATE OF l
        ), authorized AS (
          SELECT s.actor, s.status, s.security_revision
          FROM subject s
          WHERE (@signal_type = 'LinkEstablished' AND s.status = 'active' AND (
                   EXISTS (SELECT 1 FROM current_link)
                   OR EXISTS (
                     SELECT 1 FROM public.identity_session_client_bindings b
                     WHERE b.subject = s.actor AND b.product = @product
                   )
                   OR EXISTS (
                     SELECT 1 FROM public."OpenIddictAuthorizations" oa
                     JOIN public.identity_client_registrations cr ON cr.application_id = oa."ApplicationId"
                     WHERE cr.product = @product AND oa."Subject" = s.actor::text AND oa."Status" = 'valid'
                   )
                 ))
             OR (@signal_type IN ('ProtectedBusinessHistoryEstablished', 'ApplicationDisconnect')
                 AND EXISTS (SELECT 1 FROM current_link cl WHERE cl.state = 'active'))
             OR (@signal_type = 'ReviewStatus' AND EXISTS (SELECT 1 FROM current_link))
        ), inserted_receipt AS (
          INSERT INTO public.identity_signal_receipts
            (product, signal_id, actor, signal_type, case_id, review_status, received_at_utc)
          SELECT @product, @signal_id, a.actor, @signal_type, @case_id, @review_status, @now
          FROM authorized a
          ON CONFLICT (product, signal_id) DO NOTHING
          RETURNING actor
        ), link_upserted AS (
          INSERT INTO public.identity_product_links
            (product, actor, state, linked_at_utc, disconnected_at_utc, protected_history, protected_at_utc, updated_at_utc)
          SELECT @product, ir.actor, 'active', @now, NULL, false, NULL, @now
          FROM inserted_receipt ir
          WHERE @signal_type = 'LinkEstablished'
          ON CONFLICT (product, actor) DO UPDATE
          SET state = 'active',
              disconnected_at_utc = NULL,
              updated_at_utc = EXCLUDED.updated_at_utc
          RETURNING actor
        ), protected_link AS (
          UPDATE public.identity_product_links l
          SET protected_history = true,
              protected_at_utc = COALESCE(l.protected_at_utc, @now),
              updated_at_utc = @now
          FROM inserted_receipt ir
          WHERE @signal_type = 'ProtectedBusinessHistoryEstablished'
            AND l.product = @product AND l.actor = ir.actor
          RETURNING l.actor
        ), protected_user AS (
          UPDATE public."AspNetUsers" u
          SET "ProtectedRecovery" = true,
              "UpdatedAtUtc" = @now
          FROM inserted_receipt ir
          WHERE @signal_type = 'ProtectedBusinessHistoryEstablished'
            AND u."Id" = ir.actor AND NOT u."ProtectedRecovery"
          RETURNING u."Id"
        ), disconnected_link AS (
          UPDATE public.identity_product_links l
          SET state = 'disconnected',
              disconnected_at_utc = @now,
              updated_at_utc = @now
          FROM inserted_receipt ir
          WHERE @signal_type = 'ApplicationDisconnect'
            AND l.product = @product AND l.actor = ir.actor
          RETURNING l.actor
        ), revoked_bindings AS (
          UPDATE public.identity_session_client_bindings b
          SET revoked_at_utc = COALESCE(b.revoked_at_utc, @now)
          FROM disconnected_link dl
          WHERE @signal_type = 'ApplicationDisconnect'
            AND b.subject = dl.actor
            AND b.product = @product
            AND b.revoked_at_utc IS NULL
          RETURNING b.session_id
        ), revoked_grants AS (
          UPDATE public."OpenIddictAuthorizations" oa
          SET "Status" = 'revoked'
          FROM disconnected_link dl
          JOIN public.identity_client_registrations cr ON cr.product = @product
          WHERE @signal_type = 'ApplicationDisconnect'
            AND oa."ApplicationId" = cr.application_id
            AND oa."Subject" = dl.actor::text
            AND oa."Status" <> 'revoked'
          RETURNING oa."Id"
        ), audit_ok AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT ir.actor, 'signal', @audit_accepted, @now
          FROM inserted_receipt ir
        ), audit_denied AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT
            CASE WHEN EXISTS (SELECT 1 FROM public."AspNetUsers" WHERE "Id" = @actor) THEN @actor ELSE NULL END,
            'signal',
            CASE WHEN rm.existed AND NOT rm.matches THEN @audit_conflict ELSE @audit_denied END,
            @now
          FROM receipt_match rm
          WHERE (rm.existed AND NOT rm.matches)
             OR (NOT rm.existed AND NOT EXISTS (SELECT 1 FROM inserted_receipt))
        )
        SELECT
          CASE
            WHEN rm.existed AND rm.matches THEN 'idempotent'
            WHEN rm.existed AND NOT rm.matches THEN 'conflict'
            WHEN EXISTS (SELECT 1 FROM inserted_receipt) THEN 'committed'
            WHEN EXISTS (SELECT 1 FROM authorized) THEN 'race'
            ELSE 'not_linked'
          END AS outcome
        FROM receipt_match rm
        """;

    public async Task<ErrorOr<Receipt>> ProcessAsync(
        string product,
        Signal signal,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signal);
        var validationError = ValidateSignal(product, signal, out var actorId);
        if (validationError.HasValue)
        {
            return validationError.Value;
        }

        var normalizedProduct = product.Trim().ToLowerInvariant();
        var now = clock.GetUtcNow();
        try
        {
            var outcome = await ExecuteOnceAsync(normalizedProduct, signal, actorId, now, cancellationToken);
            if (string.Equals(outcome, "race", StringComparison.Ordinal))
            {
                outcome = await ExecuteOnceAsync(normalizedProduct, signal, actorId, now, cancellationToken);
            }

            return outcome switch
            {
                "committed" or "idempotent" => new Receipt(signal.Id, Committed: true),
                "conflict" => Errors.Events.SignalConflict,
                _ => Errors.Events.SignalNotLinked,
            };
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    private async Task<string?> ExecuteOnceAsync(
        string normalizedProduct,
        Signal signal,
        Guid actorId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using var cmd = database.CreateCommand(ProcessSignalSql);
        cmd.Parameters.AddWithValue("product", normalizedProduct);
        cmd.Parameters.AddWithValue("signal_id", signal.Id);
        cmd.Parameters.AddWithValue("actor", actorId);
        cmd.Parameters.AddWithValue("signal_type", signal.Type);
        cmd.Parameters.AddWithValue("case_id", NpgsqlDbType.Varchar, (object?)signal.CaseId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("review_status", NpgsqlDbType.Varchar, (object?)signal.Status ?? DBNull.Value);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("audit_accepted", Truncate($"accepted:{normalizedProduct}:{signal.Type}", 120));
        cmd.Parameters.AddWithValue("audit_conflict", Truncate($"conflict:{normalizedProduct}:{signal.Type}", 120));
        cmd.Parameters.AddWithValue("audit_denied", Truncate($"denied:{normalizedProduct}:{signal.Type}", 120));
        return await cmd.ExecuteScalarAsync(cancellationToken) as string;
    }

    private static Error? ValidateSignal(string product, Signal signal, out Guid actorId)
    {
        actorId = Guid.Empty;
        if (string.IsNullOrWhiteSpace(product)
            || string.IsNullOrWhiteSpace(signal.Id) || signal.Id.Length > 128
            || string.IsNullOrWhiteSpace(signal.Sub) || signal.Sub.Length > 128
            || !Guid.TryParse(signal.Sub, out actorId))
        {
            return Errors.Events.SignalInvalid;
        }

        return signal.Type switch
        {
            SignalTypes.LinkEstablished
            or SignalTypes.ProtectedBusinessHistoryEstablished
            or SignalTypes.ApplicationDisconnect when signal.CaseId is null && signal.Status is null => null,
            SignalTypes.ReviewStatus
                when !string.IsNullOrWhiteSpace(signal.CaseId) && signal.CaseId.Length <= 128
                && !string.IsNullOrWhiteSpace(signal.Status) && signal.Status.Length <= 128 => null,
            _ => Errors.Events.SignalInvalid,
        };
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];
}
