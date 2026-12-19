using ErrorOr;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Application.Common.Interfaces;

public interface IUnitOfWork
{
    Task<int> SaveChangesAsync(CancellationToken cancellationToken);
    bool IsConcurrencyConflict(Exception exception);
    bool IsWriteFailure(Exception exception);
}

public interface IFeatureSwitchRepository
{
    Task<bool> IsEnabledAsync(string name, CancellationToken cancellationToken);
    Task<FeatureSwitch?> FindByNameAsync(string name, CancellationToken cancellationToken);
    Task<IReadOnlyList<FeatureSwitch>> ListAsync(CancellationToken cancellationToken);
    Task AddAuditAsync(FeatureSwitchAudit audit, CancellationToken cancellationToken);
}

public interface IOutboundMessageDispatcher
{
    Task<ErrorOr<Guid>> EnqueueEmailAsync(DeliveryMessage message, CancellationToken cancellationToken);
    Task<ErrorOr<Guid>> EnqueueSmsAsync(DeliveryMessage message, CancellationToken cancellationToken);
}

public interface ICapturedMessageReader
{
    Task<IReadOnlyList<DeliveryMessage>> ListAsync(
        DeliveryChannel? channel,
        int limit,
        CancellationToken cancellationToken);
}

public interface IDeliveryOutboxProcessor
{
    Task<int> ProcessPendingBatchAsync(int batchSize, CancellationToken cancellationToken);
}
