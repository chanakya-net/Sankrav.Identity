namespace Sankrav.Identity.Host.Services;

internal enum CredentialCheck { None, Registry, Signing, Full }

internal sealed class CredentialRefreshOptions
{
    public int RegistryReconciliationSeconds { get; set; } = 300;
    public int SigningKeyVerificationSeconds { get; set; } = 300;
    public int FullVerificationSeconds { get; set; } = 300;
    public int FailureRetryInitialSeconds { get; set; } = 5;
    public int FailureRetryMaximumSeconds { get; set; } = 60;

    internal bool IsValid =>
        RegistryReconciliationSeconds >= 5
        && SigningKeyVerificationSeconds >= RegistryReconciliationSeconds
        && SigningKeyVerificationSeconds <= 300
        && FullVerificationSeconds >= SigningKeyVerificationSeconds
        && FullVerificationSeconds <= 3600
        && FailureRetryInitialSeconds is >= 1 and <= 5
        && FailureRetryMaximumSeconds >= FailureRetryInitialSeconds
        && FailureRetryMaximumSeconds <= 60;
}

// One consumer owns these monotonic deadlines. Notifications never postpone a scheduled verification.
internal sealed class CredentialRefreshSchedule(CredentialRefreshOptions options)
{
    private TimeSpan _registryDue;
    private TimeSpan _signingDue;
    private TimeSpan _fullDue;
    private TimeSpan? _retryDue;
    private int _retrySeconds = options.FailureRetryInitialSeconds;

    internal TimeSpan? LastFull { get; private set; }

    internal CredentialCheck Due(TimeSpan now, bool notified, bool unhealthy)
    {
        if (_retryDue is { } retry)
        {
            if (now >= retry)
            {
                return CredentialCheck.Full;
            }

            return notified ? CredentialCheck.Registry : CredentialCheck.None;
        }

        if (unhealthy || now >= _fullDue)
        {
            return CredentialCheck.Full;
        }

        if (now >= _signingDue)
        {
            return CredentialCheck.Signing;
        }

        return notified || now >= _registryDue ? CredentialCheck.Registry : CredentialCheck.None;
    }

    internal TimeSpan Wait(TimeSpan now)
    {
        var next = _registryDue < _signingDue ? _registryDue : _signingDue;
        next = _retryDue ?? (next < _fullDue ? next : _fullDue);
        return TimeSpan.FromMilliseconds(Math.Clamp((next - now).TotalMilliseconds, 0, 5000));
    }

    internal void Record(CredentialCheck check, TimeSpan started, TimeSpan completed, bool healthy)
    {
        if (check == CredentialCheck.Registry && _retryDue.HasValue)
        {
            return;
        }

        if (!healthy)
        {
            _retryDue = completed + TimeSpan.FromSeconds(_retrySeconds);
            _retrySeconds = Math.Min(options.FailureRetryMaximumSeconds, 2 * _retrySeconds);
            return;
        }

        _retryDue = null;
        _retrySeconds = options.FailureRetryInitialSeconds;
        _registryDue = started + TimeSpan.FromSeconds(options.RegistryReconciliationSeconds);
        if (check is CredentialCheck.Signing or CredentialCheck.Full)
        {
            _signingDue = started + TimeSpan.FromSeconds(options.SigningKeyVerificationSeconds);
        }

        if (check == CredentialCheck.Full)
        {
            LastFull = completed;
            _fullDue = started + TimeSpan.FromSeconds(options.FullVerificationSeconds);
        }
    }
}
