using ErrorOr;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed class AccountLifecycleStore(
    NpgsqlDataSource database,
    CredentialWriter credentials,
    TimeProvider clock) : IAccountLifecycleService
{
    internal const string RequestDeletionReviewSql = """
        WITH changed AS (
          SELECT u."Id" AS actor, u.security_revision AS revision
          FROM public."AspNetUsers" u
          WHERE u."Id" = @actor AND u."Status" IN ('active', 'disabled')
          FOR UPDATE OF u
        ), affected_products AS MATERIALIZED (
          SELECT DISTINCT product
          FROM (
            SELECT l.product FROM public.identity_product_links l
            JOIN changed ch ON l.actor = ch.actor
            WHERE l.state = 'active'
            UNION
            SELECT b.product FROM public.identity_session_client_bindings b
            JOIN changed ch ON b.subject = ch.actor
            WHERE b.product <> '' AND b.revoked_at_utc IS NULL
          ) src
          ORDER BY product
        ), bumped_counters AS (
          INSERT INTO public.identity_product_stream_counters (product, last_position, updated_at_utc)
          SELECT ap.product, 1, @now
          FROM affected_products ap
          ON CONFLICT (product) DO UPDATE
          SET last_position = public.identity_product_stream_counters.last_position + 1,
              updated_at_utc = EXCLUDED.updated_at_utc
          RETURNING product, last_position
        ), outbox_rows AS (
          INSERT INTO public.identity_event_outbox
            (id, product, stream_position, actor, event_type, occurred_at_utc, payload_version,
             payload_json, priority, origin_product, logout_scope, logout_sid, status, attempts, next_attempt_at_utc)
          SELECT
            gen_random_uuid(), bc.product, bc.last_position, ch.actor, 'DeletionReviewRequested', @now, 1,
            @payload_json, 10, NULL, NULL, NULL, 'pending', 0, @now
          FROM changed ch
          CROSS JOIN bumped_counters bc
          RETURNING id
        ), ev AS (
          INSERT INTO public.account_event (actor, event_type, revision, recorded)
          SELECT actor, 'DeletionReviewRequested', revision, @now FROM changed
        ), audit AS (
          INSERT INTO public.account_audit (actor, method, outcome, recorded)
          SELECT actor, 'lifecycle', @audit_outcome, @now FROM changed
        )
        SELECT EXISTS(SELECT 1 FROM changed)
        FROM (SELECT 1) _anchor
        LEFT JOIN LATERAL (
          SELECT pg_notify('identity_event_outbox_ready', '1')
          WHERE EXISTS (SELECT 1 FROM outbox_rows)
        ) _notify ON true
        """;

    public Task<ErrorOr<AccountLifecycleOutcome>> DisableAccountAsync(
        Guid accountId,
        string reason,
        string actor,
        CancellationToken cancellationToken) =>
        RunRevisionTransitionAsync(
            accountId, reason, actor,
            LifecycleCommand.Disable(accountId, reason, actor),
            cancellationToken);

    public Task<ErrorOr<AccountLifecycleOutcome>> EnableAccountAsync(
        Guid accountId,
        string reason,
        string actor,
        CancellationToken cancellationToken) =>
        RunRevisionTransitionAsync(
            accountId, reason, actor,
            LifecycleCommand.Enable(accountId, reason, actor),
            cancellationToken);

    public Task<ErrorOr<AccountLifecycleOutcome>> CloseAccountAsync(
        Guid accountId,
        string reason,
        string actor,
        CancellationToken cancellationToken) =>
        RunRevisionTransitionAsync(
            accountId, reason, actor,
            LifecycleCommand.Close(accountId, reason, actor),
            cancellationToken);

    public async Task<ErrorOr<long>> WithdrawContactVerificationAsync(
        Guid accountId,
        Guid contactId,
        string reason,
        string actor,
        CancellationToken cancellationToken)
    {
        if (accountId == Guid.Empty || contactId == Guid.Empty || string.IsNullOrWhiteSpace(actor))
        {
            return Errors.Events.InvalidRequest;
        }

        try
        {
            var version = await credentials.WithdrawContactVerificationAsync(
                accountId,
                contactId,
                LifecycleCommand.FormatOutcome("verification_withdrawn", reason, actor),
                clock.GetUtcNow(),
                cancellationToken);
            return version.HasValue ? version.Value : Errors.Events.AccountTransitionInvalid;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    public async Task<ErrorOr<Success>> RequestDeletionReviewAsync(
        Guid accountId,
        string caseId,
        string actor,
        CancellationToken cancellationToken)
    {
        var payload = EventPayloadBuilder.DeletionReviewRequested(caseId);
        if (accountId == Guid.Empty || string.IsNullOrWhiteSpace(actor) || payload.IsError)
        {
            return Errors.Events.InvalidRequest;
        }

        try
        {
            await using var cmd = database.CreateCommand(RequestDeletionReviewSql);
            cmd.Parameters.AddWithValue("actor", accountId);
            cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
            cmd.Parameters.AddWithValue("payload_json", payload.Value.PayloadJson);
            cmd.Parameters.AddWithValue("audit_outcome", LifecycleCommand.FormatOutcome("deletion_review", caseId, actor));
            return await cmd.ExecuteScalarAsync(cancellationToken) is true
                ? Result.Success
                : Errors.Events.AccountTransitionInvalid;
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }

    private async Task<ErrorOr<AccountLifecycleOutcome>> RunRevisionTransitionAsync(
        Guid accountId,
        string reason,
        string actor,
        RevisionTransitionWrite request,
        CancellationToken cancellationToken)
    {
        if (accountId == Guid.Empty || string.IsNullOrWhiteSpace(reason) || string.IsNullOrWhiteSpace(actor))
        {
            return Errors.Events.InvalidRequest;
        }

        try
        {
            var result = await credentials.ExecuteRevisionTransitionAsync(request, clock.GetUtcNow(), cancellationToken);
            return result is null
                ? Errors.Events.AccountTransitionInvalid
                : new AccountLifecycleOutcome(accountId, result.Value.Status, result.Value.Revision, result.Value.RevokedSessions);
        }
        catch (NpgsqlException)
        {
            return Errors.Events.ServiceUnavailable;
        }
    }
}
