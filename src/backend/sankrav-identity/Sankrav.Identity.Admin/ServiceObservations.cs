using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sankrav.Identity.Admin;

// Optional read-only collector mount. A missing or stale sample must never be presented as a healthy zero.
internal sealed record ServiceObservations(
    string Environment, DateTimeOffset Observed, int WindowSeconds,
    long? LoginFailures, long? Lockouts, long? Redemptions, double? RedemptionP95Ms,
    double? StatusP95Ms, double? StatusP99Ms, long? SmsAttempts, long? KeyMisses,
    bool? LimiterAvailable, bool? SyntheticLogin, bool? AuditVerified)
{
    private static readonly JsonSerializerOptions Strict = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        NumberHandling = JsonNumberHandling.Strict
    };

    internal static async Task<ServiceObservations?> ReadAsync(
        string? file, string environment, TimeProvider clock, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(file))
        {
            return null;
        }
        try
        {
            await using var stream = File.OpenRead(file);
            if (stream.Length is 0 or > 4096)
            {
                return null;
            }
            var sample = await JsonSerializer.DeserializeAsync<ServiceObservations>(stream, Strict, ct);
            if (sample is null || sample.Environment != environment || sample.WindowSeconds is < 1 or > 3600
                || sample.LoginFailures < 0 || sample.Lockouts < 0 || sample.Redemptions < 0
                || sample.RedemptionP95Ms < 0 || sample.SmsAttempts < 0 || sample.KeyMisses < 0
                || sample.StatusP95Ms < 0 || sample.StatusP99Ms < 0 || sample.StatusP95Ms > sample.StatusP99Ms)
            {
                return null;
            }
            var age = clock.GetUtcNow() - sample.Observed;
            return age.TotalSeconds >= 0 && age.TotalSeconds < sample.WindowSeconds * 2 ? sample : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }
}
