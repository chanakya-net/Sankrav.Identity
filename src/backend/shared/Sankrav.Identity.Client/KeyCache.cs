using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Sankrav.Identity.Client;

internal sealed class KeyCache
{
    private readonly RefreshCache<Dictionary<string, JsonWebKey>> _cache;

    internal KeyCache(IdentityHttp http, TimeProvider clock, string endpoint, TimeSpan maxAge)
    {
        _cache = new RefreshCache<Dictionary<string, JsonWebKey>>(clock, async () =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, http.Endpoint(endpoint));
            var response = await http.SendAsync(request, 65_536, CancellationToken.None);
            var keys = Parse(response.Body);
            var age = response.CacheAge is { } supplied && supplied < maxAge ? supplied : maxAge;
            return new RefreshValue<Dictionary<string, JsonWebKey>>(keys, clock.GetUtcNow() + age);
        });
    }

    internal async Task<JsonWebKey> FindAsync(string kid, CancellationToken ct)
    {
        var keys = await _cache.GetAsync(value => value.ContainsKey(kid), ct);
        return keys[kid];
    }

    private static Dictionary<string, JsonWebKey> Parse(byte[] bytes)
    {
        try
        {
            using var strict = IdentityHttp.Parse(bytes);
            var set = new JsonWebKeySet(Encoding.UTF8.GetString(bytes));
            if (set.Keys.Count is < 1 or > 16)
            {
                throw new IdentityClientException("invalid_metadata");
            }
            var keys = new Dictionary<string, JsonWebKey>(StringComparer.Ordinal);
            foreach (var key in set.Keys)
            {
                if (!TokenValidation.ValidKeyId(key.Kid) || key.Kty != "RSA" || key.Alg != "RS256" || key.Use != "sig"
                    || key.KeySize < 2048 || key.HasPrivateKey || !keys.TryAdd(key.Kid, key))
                {
                    throw new IdentityClientException("invalid_metadata");
                }
            }
            return keys;
        }
        catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException or FormatException)
        {
            throw new IdentityClientException("invalid_metadata");
        }
    }
}

internal sealed class IdentityKeys(IdentityHttp http, TimeProvider clock)
{
    internal KeyCache Oidc { get; } = new(http, clock, "/.well-known/jwks", TimeSpan.FromMinutes(5));
    internal KeyCache Events { get; } = new(http, clock, "/.well-known/event-jwks", TimeSpan.FromSeconds(30));
}
