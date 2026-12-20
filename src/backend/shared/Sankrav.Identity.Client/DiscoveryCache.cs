using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Sankrav.Identity.Client;

internal sealed class DiscoveryCache
{
    private readonly IdentityHttp _http;
    private readonly IOptions<IdentityClientOptions> _options;
    private readonly TimeProvider _clock;
    private readonly RefreshCache<OpenIdConnectConfiguration> _cache;

    public DiscoveryCache(IdentityHttp http, IOptions<IdentityClientOptions> options, TimeProvider clock)
    {
        _http = http;
        _options = options;
        _clock = clock;
        _cache = new RefreshCache<OpenIdConnectConfiguration>(clock, LoadAsync);
    }

    internal Task<OpenIdConnectConfiguration> GetAsync(CancellationToken ct) => _cache.GetAsync(_ => true, ct);

    private async Task<RefreshValue<OpenIdConnectConfiguration>> LoadAsync()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, _http.Endpoint("/.well-known/openid-configuration"));
        var response = await _http.SendAsync(request, 32_768, CancellationToken.None);
        try
        {
            using var strict = IdentityHttp.Parse(response.Body);
            var config = OpenIdConnectConfiguration.Create(Encoding.UTF8.GetString(response.Body));
            if (config.Issuer != _options.Value.Issuer || config.AuthorizationEndpoint != _http.Endpoint("/connect/authorize").AbsoluteUri
                || config.TokenEndpoint != _http.Endpoint("/connect/token").AbsoluteUri
                || config.JwksUri != _http.Endpoint("/.well-known/jwks").AbsoluteUri
                || config.EndSessionEndpoint != _http.Endpoint("/connect/logout").AbsoluteUri
                || !config.ResponseTypesSupported.Contains("code") || !config.IdTokenSigningAlgValuesSupported.Contains("RS256")
                || !config.CodeChallengeMethodsSupported.Contains("S256")
                || !config.TokenEndpointAuthMethodsSupported.Contains("client_secret_post"))
            {
                throw new IdentityClientException("invalid_metadata");
            }
            var age = response.CacheAge is { } supplied && supplied < TimeSpan.FromMinutes(5) ? supplied : TimeSpan.FromMinutes(5);
            return new RefreshValue<OpenIdConnectConfiguration>(config, _clock.GetUtcNow() + age);
        }
        catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new IdentityClientException("invalid_metadata");
        }
    }
}
