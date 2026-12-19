using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Domain.Entities;

public sealed class DeliveryMessage
{
    private DeliveryMessage()
    {
    }

    public Guid Id { get; private set; }
    public DeliveryChannel Channel { get; private set; }
    public string Recipient { get; private set; } = string.Empty;
    public string Subject { get; private set; } = string.Empty;
    public string Body { get; private set; } = string.Empty;
    public string CorrelationId { get; private set; } = string.Empty;
    public DeliveryStatus Status { get; private set; }
    public int AttemptCount { get; private set; }
    public DateTimeOffset CreatedAtUtc { get; private set; }
    public DateTimeOffset NextAttemptAtUtc { get; private set; }
    public DateTimeOffset? DeliveredAtUtc { get; private set; }

    public static ErrorOr<DeliveryMessage> CreateEmail(
        string recipient,
        string subject,
        string body,
        string correlationId,
        DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(recipient))
        {
            return Errors.Delivery.RecipientRequired;
        }

        if (string.IsNullOrWhiteSpace(subject))
        {
            return Errors.Delivery.SubjectRequired;
        }

        if (string.IsNullOrWhiteSpace(body))
        {
            return Errors.Delivery.BodyRequired;
        }

        return new DeliveryMessage
        {
            Id = Guid.CreateVersion7(),
            Channel = DeliveryChannel.Email,
            Recipient = recipient.Trim(),
            Subject = subject.Trim(),
            Body = body,
            CorrelationId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId.Trim(),
            Status = DeliveryStatus.Pending,
            AttemptCount = 0,
            CreatedAtUtc = nowUtc,
            NextAttemptAtUtc = nowUtc,
        };
    }

    public static ErrorOr<DeliveryMessage> CreateSms(
        string recipient,
        string body,
        string correlationId,
        DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(recipient))
        {
            return Errors.Delivery.RecipientRequired;
        }

        if (string.IsNullOrWhiteSpace(body))
        {
            return Errors.Delivery.BodyRequired;
        }

        return new DeliveryMessage
        {
            Id = Guid.CreateVersion7(),
            Channel = DeliveryChannel.Sms,
            Recipient = recipient.Trim(),
            Subject = string.Empty,
            Body = body,
            CorrelationId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId.Trim(),
            Status = DeliveryStatus.Pending,
            AttemptCount = 0,
            CreatedAtUtc = nowUtc,
            NextAttemptAtUtc = nowUtc,
        };
    }

    public bool TryMarkInProgress(DateTimeOffset leaseExpiresAtUtc, int maxAttempts = 5)
    {
        AttemptCount++;
        if (AttemptCount > maxAttempts)
        {
            Status = DeliveryStatus.Failed;
            return false;
        }

        Status = DeliveryStatus.InProgress;
        NextAttemptAtUtc = leaseExpiresAtUtc;
        return true;
    }

    public void MarkDelivered(DateTimeOffset nowUtc)
    {
        if (Status != DeliveryStatus.InProgress)
        {
            AttemptCount++;
        }

        Status = DeliveryStatus.Delivered;
        DeliveredAtUtc = nowUtc;
    }

    public void RecordAttemptFailure(DateTimeOffset nowUtc, int maxAttempts = 5)
    {
        if (Status != DeliveryStatus.InProgress)
        {
            AttemptCount++;
        }

        if (AttemptCount >= maxAttempts)
        {
            Status = DeliveryStatus.Failed;
            return;
        }

        Status = DeliveryStatus.Pending;
        var backoffSeconds = Math.Min(300, 1 << Math.Min(AttemptCount, 8));
        NextAttemptAtUtc = nowUtc.AddSeconds(backoffSeconds);
    }
}
