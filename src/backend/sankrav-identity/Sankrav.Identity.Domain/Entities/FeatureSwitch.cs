using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Domain.Entities;

public sealed class FeatureSwitch
{
    public const string SmsDelivery = "sms_delivery";
    public const string ClientEmergencyDisable = "client_emergency_disable";
    public const string EventDelivery = "event_delivery";
    public const string ClosureProcessing = "closure_processing";
    public const string MfaEnrollmentAvailable = "mfa_enrollment_available";
    public const string MfaCustomerMandatory = "mfa_customer_mandatory";
    public const string Passkeys = "passkeys";

    private FeatureSwitch()
    {
    }

    public string Name { get; private set; } = string.Empty;
    public bool Enabled { get; private set; }
    public string Description { get; private set; } = string.Empty;
    public DateTimeOffset UpdatedAtUtc { get; private set; }
    public string UpdatedBy { get; private set; } = string.Empty;

    public static ErrorOr<FeatureSwitch> Create(
        string name,
        bool enabled,
        string description,
        string updatedBy,
        DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return Errors.FeatureSwitch.NameRequired;
        }

        if (string.IsNullOrWhiteSpace(updatedBy))
        {
            return Errors.FeatureSwitch.ActorRequired;
        }

        return new FeatureSwitch
        {
            Name = name.Trim(),
            Enabled = enabled,
            Description = description?.Trim() ?? string.Empty,
            UpdatedBy = updatedBy.Trim(),
            UpdatedAtUtc = nowUtc,
        };
    }

    public ErrorOr<FeatureSwitchAudit> SetEnabled(
        bool enabled,
        string actor,
        string reason,
        DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            return Errors.FeatureSwitch.ActorRequired;
        }

        if (string.IsNullOrWhiteSpace(reason))
        {
            return Errors.FeatureSwitch.ReasonRequired;
        }

        var previous = Enabled;
        Enabled = enabled;
        UpdatedBy = actor.Trim();
        UpdatedAtUtc = nowUtc;

        return FeatureSwitchAudit.Create(
            Name,
            previous,
            enabled,
            UpdatedBy,
            reason.Trim(),
            nowUtc);
    }
}
