using ErrorOr;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class SignalStore(
    NpgsqlDataSource database,
    TimeProvider clock, ServiceAdmission admission) : ISignalService
{
    // Exactly 1 round trip for every signal outcome (new, idempotent retry, conflict, not linked).
    internal const string ProcessSignalSql = $"""
        WITH {ServiceAdmission.Signal}, budget AS MATERIALIZED (
          SELECT b.*, least(120, b.tokens + greatest(0, extract(epoch FROM @now - nullif(b.refilled,'-infinity')))) AS available,
            CASE @signal_type
              WHEN 'LinkEstablished' THEN b.links < b.link_limit
              WHEN 'ProtectedBusinessHistoryEstablished' THEN b.protections < b.protection_limit
              WHEN 'ApplicationDisconnect' THEN b.disconnects < b.disconnect_limit
              WHEN 'ReviewStatus' THEN b.reviews < b.review_limit
              ELSE false END AS room
          FROM public.identity_signal_budget b CROSS JOIN current_service
          WHERE b.product=@product FOR UPDATE OF b
        ), existing_receipt AS (
          SELECT product, signal_id, actor, signal_type, case_id, review_status, review_revision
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
                AND er.review_revision IS NOT DISTINCT FROM @review_revision
            ) AS matches FROM budget WHERE available >= 1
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
        ), review_scope AS MATERIALIZED (
          SELECT c.id, d.status, d.product_revision
          FROM public.identity_cases c
          JOIN subject s ON s.actor=c.actor
          JOIN public.identity_case_dependencies d ON d.case_id=c.id AND d.product=@product
          WHERE @signal_type='ReviewStatus' AND c.id=@case_id::uuid AND c.kind='closure'
            AND c.state IN ('pending','review','blocked','approved')
          FOR UPDATE OF c,d
        ), open_review AS (
          SELECT * FROM review_scope
          WHERE (@review_revision IS NOT NULL AND @review_revision > COALESCE(product_revision,0))
             OR (@review_revision IS NULL AND (
                 product_revision IS NULL OR (product_revision=0 AND @review_status IN ('Blocked','Pending'))))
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
             OR (@signal_type = 'ReviewStatus' AND EXISTS (SELECT 1 FROM open_review))
        ), inserted_receipt AS (
          INSERT INTO public.identity_signal_receipts
            (product, signal_id, actor, signal_type, case_id, review_status, review_revision, received_at_utc)
          SELECT @product, @signal_id, a.actor, @signal_type, @case_id, @review_status, @review_revision, @now
          FROM authorized a CROSS JOIN budget b WHERE b.room
          ON CONFLICT (product, signal_id) DO NOTHING
          RETURNING actor
        ), review_updated AS (
          UPDATE public.identity_case_dependencies d SET status=@review_status,
            product_revision=CASE WHEN @review_revision IS NULL AND @review_status='Pending' THEN d.product_revision
                ELSE COALESCE(@review_revision,0) END
          FROM inserted_receipt ir,open_review r
          WHERE d.case_id=r.id AND d.product=@product
          RETURNING d.case_id
        ), case_updated AS (
          UPDATE public.identity_cases c SET version=c.version+1,updated_at=@now,
            state=CASE WHEN @review_status='Blocked' OR EXISTS (
                SELECT 1 FROM identity_case_dependencies d WHERE d.case_id=c.id AND d.product<>@product AND d.status='Blocked'
              ) THEN 'blocked'
              WHEN c.state IN ('approved','blocked') THEN 'review' ELSE c.state END
          FROM review_updated r WHERE c.id=r.case_id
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
          FROM receipt_match rm CROSS JOIN budget b
          WHERE b.denials < b.denial_limit AND ((rm.existed AND NOT rm.matches)
             OR (NOT rm.existed AND NOT EXISTS (SELECT 1 FROM inserted_receipt)
                 AND (@final_attempt OR (NOT EXISTS (SELECT 1 FROM authorized) AND NOT EXISTS (SELECT 1 FROM review_scope)))))
          AND (b.room OR NOT EXISTS (SELECT FROM authorized))
          RETURNING 1
        ), decision AS MATERIALIZED (
          SELECT CASE
            WHEN NOT EXISTS (SELECT FROM current_service) THEN 'not_linked'
            WHEN NOT EXISTS (SELECT FROM budget) THEN 'unavailable'
            WHEN NOT EXISTS (SELECT FROM receipt_match) THEN 'limited'
            WHEN EXISTS (SELECT FROM receipt_match WHERE matches) THEN 'idempotent'
            WHEN EXISTS (SELECT FROM inserted_receipt) THEN 'committed'
            WHEN EXISTS (SELECT FROM authorized) AND NOT (SELECT room FROM budget) THEN 'capacity'
            WHEN EXISTS (SELECT FROM audit_denied) THEN
              CASE WHEN EXISTS (SELECT FROM receipt_match WHERE existed) OR EXISTS (SELECT FROM review_scope)
                   THEN 'conflict' ELSE 'not_linked' END
            WHEN NOT @final_attempt AND (EXISTS (SELECT FROM authorized) OR EXISTS (SELECT FROM review_scope)) THEN 'race'
            ELSE 'capacity'
          END AS outcome
        ), charged AS (
          UPDATE public.identity_signal_budget q SET
            tokens=b.available-1, refilled=greatest(@now,b.refilled),
            links=b.links+(d.outcome='committed' AND @signal_type='LinkEstablished')::int,
            protections=b.protections+(d.outcome='committed' AND @signal_type='ProtectedBusinessHistoryEstablished')::int,
            disconnects=b.disconnects+(d.outcome='committed' AND @signal_type='ApplicationDisconnect')::int,
            reviews=b.reviews+(d.outcome='committed' AND @signal_type='ReviewStatus')::int,
            denials=b.denials+(EXISTS (SELECT FROM audit_denied))::int
          FROM budget b CROSS JOIN decision d
          WHERE q.product=b.product AND d.outcome NOT IN ('race','limited')
        )
        SELECT outcome FROM decision
        """;

    public Task<ErrorOr<Receipt>> ProcessAsync(string product, Signal signal, CancellationToken cancellationToken) =>
        ProcessInternalAsync(product, signal, null, cancellationToken);

    public Task<ErrorOr<Receipt>> ProcessReviewAsync(
        string product, ProductReviewResponse response, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.Revision <= 0)
        {
            return Task.FromResult<ErrorOr<Receipt>>(Errors.Events.SignalInvalid);
        }
        var signal = new Signal(response.Id, response.Sub, SignalTypes.ReviewStatus, response.CaseId, response.Status);
        return ProcessInternalAsync(product, signal, response.Revision, cancellationToken);
    }

    private async Task<ErrorOr<Receipt>> ProcessInternalAsync(
        string product, Signal signal, long? reviewRevision, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signal);
        var validationError = ValidateSignal(product, signal, out var actorId);
        if (validationError.HasValue)
        {
            return validationError.Value;
        }

        var normalizedProduct = product.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(admission.Digest))
        {
            return Errors.Events.SignalNotLinked;
        }
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(1));
        var now = clock.GetUtcNow();
        try
        {
            var attempt = new SignalAttempt(now, reviewRevision, Final: false);
            var outcome = await ExecuteOnceAsync(normalizedProduct, signal, actorId, attempt, deadline.Token);
            if (string.Equals(outcome, "race", StringComparison.Ordinal))
            {
                outcome = await ExecuteOnceAsync(normalizedProduct, signal, actorId, attempt with { Final = true }, deadline.Token);
            }

            return outcome switch
            {
                "committed" or "idempotent" => new Receipt(signal.Id, Committed: true),
                "conflict" => Errors.Events.SignalConflict,
                "not_linked" => Errors.Events.SignalNotLinked,
                "limited" => Errors.Events.SignalThrottled,
                "capacity" => Errors.Events.SignalCapacity,
                _ => Errors.Events.ServiceUnavailable,
            };
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Errors.Events.ServiceUnavailable;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    private sealed record SignalAttempt(DateTimeOffset Now, long? ReviewRevision, bool Final);

    private async Task<string?> ExecuteOnceAsync(
        string normalizedProduct,
        Signal signal,
        Guid actorId,
        SignalAttempt attempt,
        CancellationToken cancellationToken)
    {
        await using var cmd = database.CreateCommand(ProcessSignalSql);
        ServiceAdmission.Bind(cmd, admission);
        cmd.Parameters.AddWithValue("product", normalizedProduct);
        cmd.Parameters.AddWithValue("signal_id", signal.Id);
        cmd.Parameters.AddWithValue("actor", actorId);
        cmd.Parameters.AddWithValue("signal_type", signal.Type);
        var reviewId = signal.CaseId is null ? null : Guid.ParseExact(signal.CaseId, "D").ToString("D");
        cmd.Parameters.AddWithValue("case_id", NpgsqlDbType.Varchar, (object?)reviewId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("review_status", NpgsqlDbType.Varchar, (object?)signal.Status ?? DBNull.Value);
        cmd.Parameters.AddWithValue("review_revision", NpgsqlDbType.Bigint, (object?)attempt.ReviewRevision ?? DBNull.Value);
        cmd.Parameters.AddWithValue("final_attempt", attempt.Final);
        cmd.Parameters.AddWithValue("now", attempt.Now);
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
                when Guid.TryParseExact(signal.CaseId, "D", out _)
                && signal.Status is "Pending" or "Ready" or "Blocked" => null,
            _ => Errors.Events.SignalInvalid,
        };
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];
}
