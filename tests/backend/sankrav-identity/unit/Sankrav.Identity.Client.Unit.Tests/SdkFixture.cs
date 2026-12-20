using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace Sankrav.Identity.Client.Unit.Tests;

internal sealed class SdkFixture : IDisposable
{
    private static readonly JsonSerializerOptions WireJson = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };
    internal const string Issuer = "https://accounts.sankrav.test";
    internal const string Product = "messages-sim";
    internal const string ClientId = "messages-sim-web";
    internal const string Verifier = "abcdefghijklmnopqrstuvwxyz1234567890ABCDEFG";
    internal static readonly DateTimeOffset Start = new(2026, 12, 20, 10, 0, 0, TimeSpan.Zero);
    internal readonly RSA Oidc = RSA.Create(2048);
    internal readonly RSA Events = RSA.Create(2048);
    internal readonly TestClock Clock = new(Start);
    internal readonly RecordingHandler Handler = new();
    internal IConfigurationRoot Configuration { get; }
    private readonly ServiceProvider _provider;
    private readonly IServiceScope _scope;

    internal SdkFixture(IIdentityCredentialSource? credentials = null)
    {
        Configuration = new ConfigurationBuilder().AddInMemoryCollection(ValidSettings()).Build();
        var services = new ServiceCollection();
        services.AddSankravIdentityClient(Configuration);
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<IIdentityCredentialSource>(credentials ?? new TestCredentials());
        services.AddHttpClient("SankravIdentity").ConfigurePrimaryHttpMessageHandler(() => Handler);
        _provider = services.BuildServiceProvider();
        _scope = _provider.CreateScope();
        Handler.Responses["/.well-known/openid-configuration"] = () => Json(Discovery());
        Handler.Responses["/.well-known/jwks"] = () => Json(Jwks(Oidc, "oidc"));
        Handler.Responses["/.well-known/event-jwks"] = () => Json(Jwks(Events, "events"));
    }

    internal IIdentityProtocolClient Protocol => _scope.ServiceProvider.GetRequiredService<IIdentityProtocolClient>();
    internal IIdentityMessageValidator Validator => _scope.ServiceProvider.GetRequiredService<IIdentityMessageValidator>();
    internal IInvitationClient Invitations => _scope.ServiceProvider.GetRequiredService<IInvitationClient>();
    internal IProductIdentityClient Products => _scope.ServiceProvider.GetRequiredService<IProductIdentityClient>();
    internal long Now => Clock.GetUtcNow().ToUnixTimeSeconds();

    internal static Dictionary<string, string?> ValidSettings() => new()
    {
        ["Issuer"] = Issuer,
        ["Product"] = Product,
        ["ClientId"] = ClientId,
        ["PublicOrigin"] = "https://messages.sankrav.test",
        ["CallbackPath"] = "/auth/identity/callback",
        ["CredentialReferences:Redemption"] = "identity--code-redemption--" + ClientId,
        ["CredentialReferences:Status"] = "identity--status-query--" + Product,
        ["CredentialReferences:Signals"] = "identity--product-signal--" + Product,
        ["CredentialReferences:Delivery"] = "identity--event-delivery--" + Product,
    };

    internal static Dictionary<string, object> Discovery() => new()
    {
        ["issuer"] = Issuer,
        ["authorization_endpoint"] = Issuer + "/connect/authorize",
        ["token_endpoint"] = Issuer + "/connect/token",
        ["end_session_endpoint"] = Issuer + "/connect/logout",
        ["jwks_uri"] = Issuer + "/.well-known/jwks",
        ["response_types_supported"] = new[] { "code" },
        ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
        ["code_challenge_methods_supported"] = new[] { "S256" },
        ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_post" },
    };

    internal static object Jwks(RSA rsa, string kid)
    {
        var p = rsa.ExportParameters(false);
        return new
        {
            keys = new[]
            {
                new { kty = "RSA", alg = "RS256", use = "sig", kid,
                    n = Base64UrlEncoder.Encode(p.Modulus!), e = Base64UrlEncoder.Encode(p.Exponent!) },
            },
        };
    }

    internal Dictionary<string, object> Identity() => new()
    {
        ["iss"] = Issuer,
        ["aud"] = ClientId,
        ["sub"] = "subject",
        ["sid"] = "session",
        ["iat"] = Now,
        ["exp"] = Now + 300,
        ["nonce"] = "nonce",
        ["auth_time"] = Now - 1,
        ["amr"] = new[] { "password", "mfa", "totp" },
        ["security_revision"] = 2,
    };

    internal string Sign(object payload, string type = "JWT", string kid = "oidc", RSA? signingKey = null)
    {
        var header = Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", typ = type, kid }));
        var encoded = Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(payload));
        return SignRaw(header, encoded, signingKey ?? Oidc);
    }

    internal static string SignRaw(string header, string payload, RSA key)
    {
        var unsigned = header + "." + payload;
        var signature = key.SignData(Encoding.ASCII.GetBytes(unsigned), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return unsigned + "." + Base64UrlEncoder.Encode(signature);
    }

    internal void ReturnToken(string compact) =>
        Handler.Responses["/connect/token"] = () => Json(new { id_token = compact, access_token = "unused", token_type = "Bearer" });

    internal static HttpResponseMessage Json(object payload, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(payload, WireJson), Encoding.UTF8, "application/json") };

    internal static HttpResponseMessage Raw(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    public void Dispose()
    {
        _scope.Dispose();
        _provider.Dispose();
        Oidc.Dispose();
        Events.Dispose();
        Handler.Dispose();
    }

    internal sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
        internal void Advance(TimeSpan interval) => now += interval;
    }

    internal sealed class RecordingHandler : HttpMessageHandler
    {
        internal string? InvitationClient { get; private set; }
        internal readonly Dictionary<string, Func<HttpResponseMessage>> Responses = [];
        internal readonly List<(string Path, string Query, string? Body, string? Bearer)> Requests = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            InvitationClient = request.Headers.TryGetValues("X-Sankrav-Client", out var clients) ? clients.Single() : null;
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add((path, request.RequestUri.Query, body, request.Headers.Authorization?.Parameter));
            return Responses[path]();
        }
    }

    private sealed class TestCredentials : IIdentityCredentialSource
    {
        public ValueTask<string> GetAsync(string reference, CancellationToken cancellationToken) =>
            ValueTask.FromResult("credential-" + reference);
    }
}
