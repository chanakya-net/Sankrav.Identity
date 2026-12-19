using Sankrav.Identity.Application.Accounts;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Infrastructure.Accounts;

public sealed class PasswordPolicy : IDisposable, IPasswordBlocklist
{
    private static readonly System.Diagnostics.Metrics.Histogram<double> Duration =
        IdentityTelemetry.Meter.CreateHistogram<double>("identity.hash.ms");
    private readonly ConcurrencyLimiter _gate;
    private readonly PasswordHasher<IdentityApplicationUser> _hasher = new();
    private readonly IdentityApplicationUser _user = new();
    private readonly string _dummy;
    private readonly HashSet<string> _blocked = [];

    public PasswordPolicy(IOptions<AccountOptions> settings, IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(environment);
        var options = settings.Value;
        if (string.IsNullOrEmpty(options.BreachFile)
            && (environment.IsDevelopment() || environment.IsEnvironment("Local") || environment.IsEnvironment("Testing")))
        {
            _blocked.UnionWith([Digest("password"), Digest("12345678"), Digest("password123"), Digest("123456789")]);
        }
        else
        {
            Load(options.BreachFile);
        }

        _dummy = _hasher.HashPassword(_user, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        _gate = new ConcurrencyLimiter(new ConcurrencyLimiterOptions
        {
            PermitLimit = options.HashConcurrency,
            QueueLimit = options.HashQueue,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        });
    }

    private void Load(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || new FileInfo(path).Length > 6_500_000)
        {
            throw new InvalidOperationException("Supply a bounded Accounts:BreachFile.");
        }

        foreach (var line in File.ReadLines(path))
        {
            if (line.Length != 64 || !line.All(char.IsAsciiHexDigit))
            {
                throw new InvalidDataException("Expected a SHA-256 digest per line.");
            }

            _blocked.Add(line.ToUpperInvariant());
        }

        if (_blocked.Count == 0)
        {
            throw new InvalidDataException("Empty breached password dataset.");
        }
    }

    private static string Digest(string password) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password)));

    public bool Contains(string password) => _blocked.Contains(Digest(password));

    internal async Task<string?> HashAsync(string password, CancellationToken token)
    {
        using var lease = await _gate.AcquireAsync(1, token);
        if (!lease.IsAcquired)
        {
            return null;
        }

        var start = Stopwatch.GetTimestamp();
        var hash = _hasher.HashPassword(_user, password);
        Duration.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        return hash;
    }

    internal async Task<(bool Busy, bool Valid, string? Upgrade)> CheckAsync(string? hash, string password, CancellationToken token)
    {
        using var lease = await _gate.AcquireAsync(1, token);
        if (!lease.IsAcquired)
        {
            return (true, false, null);
        }

        var start = Stopwatch.GetTimestamp();
        var result = _hasher.VerifyHashedPassword(_user, hash ?? _dummy, password);
        var upgrade = result == PasswordVerificationResult.SuccessRehashNeeded ? _hasher.HashPassword(_user, password) : null;
        Duration.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        return (false, hash is not null && result != PasswordVerificationResult.Failed, upgrade);
    }

    public void Dispose() => _gate.Dispose();
}
