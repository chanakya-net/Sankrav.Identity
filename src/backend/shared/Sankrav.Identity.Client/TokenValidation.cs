using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client;

internal sealed class TokenValidation(IOptions<IdentityClientOptions> options, IOptionsMonitor<IdentityClientOptions> currentOptions,
    TimeProvider clock, IdentityKeys keys)
{
    internal const int MaximumTokenBytes = 640_000;
    private readonly JsonWebTokenHandler _handler = new() { MaximumTokenSizeInBytes = MaximumTokenBytes, MapInboundClaims = false };

    internal static bool ValidKeyId(string? value) => value is { Length: > 0 and <= 64 }
        && value.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_');

    internal async Task<T> ValidateAsync<T>(string compact, string type, string audience,
        System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> jsonType, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(compact) || compact.Length > MaximumTokenBytes)
        {
            throw new IdentityClientException("invalid_token");
        }
        var parts = compact.Split('.');
        if (parts.Length != 3 || parts.Any(p => p.Length == 0 || p.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_'))))
        {
            throw new IdentityClientException("invalid_token");
        }
        try
        {
            using var header = IdentityHttp.Parse(Base64UrlEncoder.DecodeBytes(parts[0]));
            var h = header.RootElement;
            if (h.ValueKind != JsonValueKind.Object || h.EnumerateObject().Count() != 3
                || h.GetProperty("alg").GetString() != "RS256" || h.GetProperty("typ").GetString() != type
                || !ValidKeyId(h.GetProperty("kid").GetString()))
            {
                throw new IdentityClientException("invalid_token");
            }
            var kid = h.GetProperty("kid").GetString()!;
            if (currentOptions.CurrentValue.DeniedKeyIds.Contains(kid, StringComparer.Ordinal))
            {
                throw new IdentityClientException("invalid_token");
            }
            var key = await (type == "JWT" ? keys.Oidc : keys.Events).FindAsync(kid, ct);
            if (currentOptions.CurrentValue.DeniedKeyIds.Contains(kid, StringComparer.Ordinal))
            {
                throw new IdentityClientException("invalid_token");
            }
            var now = clock.GetUtcNow();
            var parameters = new TokenValidationParameters
            {
                IssuerSigningKey = key,
                ValidateIssuerSigningKey = true,
                RequireSignedTokens = true,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ValidTypes = [type],
                ValidateIssuer = true,
                ValidIssuer = options.Value.Issuer,
                ValidateAudience = true,
                ValidAudience = audience,
                IgnoreTrailingSlashWhenValidatingAudience = false,
                ValidateLifetime = true,
                RequireExpirationTime = true,
                LifetimeValidator = (nbf, exp, _, _) =>
                    exp.HasValue && exp.Value >= now.AddSeconds(-60).UtcDateTime
                    && (!nbf.HasValue || nbf.Value <= now.AddSeconds(60).UtcDateTime),
            };
            var result = await _handler.ValidateTokenAsync(compact, parameters);
            if (!result.IsValid)
            {
                throw new IdentityClientException("invalid_token");
            }
            using var payload = IdentityHttp.Parse(Base64UrlEncoder.DecodeBytes(parts[1]));
            var parsed = payload.RootElement.Deserialize(jsonType);
            return parsed ?? throw new IdentityClientException("invalid_token");
        }
        catch (Exception e) when (e is JsonException or FormatException or KeyNotFoundException
            or ArgumentException or InvalidOperationException)
        {
            throw new IdentityClientException("invalid_token");
        }
    }

    internal bool ValidTimes(long iat, long exp)
    {
        var now = clock.GetUtcNow().ToUnixTimeSeconds();
        return iat > 0 && iat <= now + 60 && exp > iat && exp - iat <= 300 && exp >= now - 60;
    }

    internal static bool ValidText(string? value, int max = 128) =>
        value is { Length: > 0 } && value.Length <= max && !value.Any(char.IsControl);
}
