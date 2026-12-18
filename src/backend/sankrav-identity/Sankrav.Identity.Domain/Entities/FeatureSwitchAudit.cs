namespace Sankrav.Identity.Domain.Entities;

public sealed class FeatureSwitchAudit
{
    private FeatureSwitchAudit()
    {
    }

    public Guid Id { get; private set; }
    public string SwitchName { get; private set; } = string.Empty;
    public bool PreviousValue { get; private set; }
    public bool NewValue { get; private set; }
    public string Actor { get; private set; } = string.Empty;
    public string Reason { get; private set; } = string.Empty;
    public DateTimeOffset OccurredAtUtc { get; private set; }

    public static FeatureSwitchAudit Create(
        string switchName,
        bool previousValue,
        bool newValue,
        string actor,
        string reason,
        DateTimeOffset occurredAtUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(switchName);
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);

        return new FeatureSwitchAudit
        {
            Id = Guid.CreateVersion7(),
            SwitchName = switchName,
            PreviousValue = previousValue,
            NewValue = newValue,
            Actor = actor,
            Reason = reason,
            OccurredAtUtc = occurredAtUtc,
        };
    }
}
