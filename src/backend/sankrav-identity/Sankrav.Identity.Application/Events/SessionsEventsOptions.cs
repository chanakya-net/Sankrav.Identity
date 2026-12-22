using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Application.Events;

public sealed class SessionsEventsOptions
{
    public const string SectionName = "SessionsEvents";

    public int StatusBatchLimit { get; set; } = Profile.StatusLimit;
    public int StatusMaxConcurrency { get; set; } = 64;
    public int StatusQueueLimit { get; set; }
    public int DeliveryBatchLimit { get; set; } = Profile.DeliveryLimit;
    public int SnapshotPageLimit { get; set; } = Profile.PageLimit;
    /// <summary>
    /// Maximum concurrent in-flight delivery batches per product. Values &gt;= 2 reserve 1 slot for fresh
    /// priority-1 revocations (event not yet delivered); the default of 3 provides 2 standard slots (at most
    /// 1 of which may hold logout retries, keeping 1 slot available for ordinary events) plus 1 reserved
    /// revocation slot. Value 1 allows at most 1 in-flight batch total without slot reservation.
    /// </summary>
    public int MaxInFlightPerProduct { get; set; } = 3;
    public int RetryInitialSeconds { get; set; } = 1;
    public int RetryMaximumSeconds { get; set; } = 300;
    public int FailureEscalationThreshold { get; set; } = 5;
    public int LagAlertAfterSeconds { get; set; } = 60;
    public int MaxDeliveryAttempts { get; set; } = 20;
    public int LeaseDurationSeconds { get; set; } = 60;
    public int LogoutMaxConcurrency { get; set; } = 8;
    public int LogoutBudgetSeconds { get; set; } = 30;
    public int EnvelopeLifetimeSeconds { get; set; } = 300;
    public int LogoutTokenLifetimeSeconds { get; set; } = 300;
    public int LongestProductRefreshDays { get; set; } = 30;
    public int TombstoneBufferDays { get; set; } = 7;
    public int DeliveredOutboxRetentionDays { get; set; } = 37;
    public int CleanupChunkSize { get; set; } = 500;
    public int CleanupIntervalSeconds { get; set; } = 60;
    public int PausedLogoutRecheckSeconds { get; set; } = 15;
    public int SessionExpirySweepIntervalSeconds { get; set; } = 30;
    public int SessionExpirySweepBatchSize { get; set; } = 100;
    public int EventJwksCacheSeconds { get; set; } = 30;
    public string ActiveEventSigningKeyId { get; set; } = "ekid-local-2026-01";

    /// <summary>
    /// Lets Worker deliver to approved public addresses as well as private ones. Leave it off unless products have no
    /// private network. Publisher has the matching setting Publishing:AllowPublicReceivers.
    /// </summary>
    public bool AllowPublicReceivers { get; set; }

    public TimeSpan TombstoneRetention =>
        TimeSpan.FromDays(Math.Max(1, LongestProductRefreshDays) + Math.Max(1, TombstoneBufferDays));
}
