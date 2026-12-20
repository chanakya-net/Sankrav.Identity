using System.Buffers;
using ErrorOr;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Application.Events;

public sealed record StatusBatchEvaluation(
    Status[] Items,
    DateTimeOffset EvaluatedAtUtc,
    IReadOnlyList<string> InactiveCategories);

public sealed record AccountLifecycleOutcome(
    Guid AccountId,
    string Status,
    long SecurityRevision,
    int RevokedSessions);

public sealed record EventKeyRecord(
    string KeyId,
    string Algorithm,
    string State,
    string PublicJwk,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? ActivatedAtUtc,
    DateTimeOffset? RetiredAtUtc,
    DateTimeOffset? DeniedAtUtc);

public sealed record ReplayResult(
    string Product,
    long FromPosition,
    long? ToPosition,
    int RequeuedCount);

public sealed record DeliveryControlRecord(
    string ScopeKind,
    string ScopeKey,
    bool Enabled,
    string UpdatedBy,
    DateTimeOffset UpdatedAtUtc,
    string Reason);

public sealed record ProductLinkSummary(
    string Product,
    string State,
    DateTimeOffset LinkedAtUtc,
    bool ProtectedHistory,
    int PendingDeliveries,
    string? DisplayName = null);

public interface IStatusQueryService
{
    Task<ErrorOr<StatusBatchEvaluation>> QueryAsync(
        string product,
        IReadOnlyList<Binding> items,
        CancellationToken cancellationToken);
}

public interface ISignalService
{
    Task<ErrorOr<Receipt>> ProcessAsync(
        string product,
        Signal signal,
        CancellationToken cancellationToken);

    Task<ErrorOr<Receipt>> ProcessReviewAsync(string product, ProductReviewResponse response, CancellationToken cancellationToken);
}

public interface ISnapshotService
{
    Task<ErrorOr<int>> WriteSnapshotAsync(
        string product,
        long afterPosition,
        int limit,
        IBufferWriter<byte> writer,
        CancellationToken cancellationToken);
}

public interface IBackendSessionService
{
    Task<ErrorOr<Success>> TerminateAsync(
        string product,
        Binding binding,
        CancellationToken cancellationToken);
}

public interface ISessionExpirySweeper
{
    Task<ErrorOr<int>> ExpireDueSessionsAsync(CancellationToken cancellationToken);
}

public interface IAccountLifecycleService
{
    Task<ErrorOr<AccountLifecycleOutcome>> DisableAccountAsync(
        Guid accountId,
        string reason,
        string actor,
        CancellationToken cancellationToken);

    Task<ErrorOr<AccountLifecycleOutcome>> EnableAccountAsync(
        Guid accountId,
        string reason,
        string actor,
        CancellationToken cancellationToken);

    Task<ErrorOr<long>> WithdrawContactVerificationAsync(
        Guid accountId,
        Guid contactId,
        string reason,
        string actor,
        CancellationToken cancellationToken);

    Task<ErrorOr<Success>> RequestDeletionReviewAsync(
        Guid accountId,
        string caseId,
        string actor,
        CancellationToken cancellationToken);

    Task<ErrorOr<AccountLifecycleOutcome>> CloseAccountAsync(
        Guid accountId,
        string reason,
        string actor,
        CancellationToken cancellationToken);
}

public interface IEventOutboxAdminService
{
    Task<ErrorOr<ReplayResult>> ReplayAsync(
        string product,
        long fromPosition,
        long? toPosition,
        string actor,
        CancellationToken cancellationToken);

    Task<ErrorOr<DeliveryControlRecord>> SetDeliveryControlAsync(
        string scopeKind,
        string scopeKey,
        bool enabled,
        string actor,
        string reason,
        CancellationToken cancellationToken);

    Task<ErrorOr<IReadOnlyList<DeliveryControlRecord>>> ListDeliveryControlsAsync(
        CancellationToken cancellationToken);
}

public interface IEventSigningKeyManager
{
    Task<IReadOnlyList<EventKeyRecord>> ListKeysAsync(CancellationToken cancellationToken);

    Task<ErrorOr<EventKeyRecord>> RegisterNextKeyAsync(
        string keyId,
        string publicJwkJson,
        string actor,
        CancellationToken cancellationToken);

    Task<ErrorOr<EventKeyRecord>> PromoteNextKeyAsync(
        string keyId,
        string actor,
        bool force,
        CancellationToken cancellationToken);

    Task<ErrorOr<EventKeyRecord>> RetirePreviousKeyAsync(
        string keyId,
        string actor,
        bool force,
        CancellationToken cancellationToken);

    Task<ErrorOr<EventKeyRecord>> DenyKeyAsync(
        string keyId,
        string? replacementKeyId,
        string actor,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<string>> GetPublishedPublicJwksAsync(CancellationToken cancellationToken);
}
