using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Json.Schema;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Integration.Tests;

internal sealed record PkceChallenge(string Verifier, string Challenge);

internal sealed record TokenExchangeOutcome(
    HttpStatusCode StatusCode,
    string RawBody,
    string? IdToken,
    string? Error,
    string? ProblemCode,
    string? TraceId);

internal sealed record AuthorizeParams(
    string ClientId,
    string RedirectUri,
    string Scope,
    string State,
    string Nonce,
    string CodeChallenge,
    string CodeChallengeMethod = "S256",
    string? ExtraQuery = null);

internal sealed record RedeemParams(
    string ClientId,
    string RedirectUri,
    string Code,
    string CodeVerifier,
    string? ClientSecret = null,
    bool UseBasicAuth = false,
    string GrantType = "authorization_code");

internal sealed partial class StubOidcClient(HttpClient http)
{
    public static PkceChallenge CreatePkce()
    {
        var verifierBytes = RandomNumberGenerator.GetBytes(32);
        var verifier = Base64UrlEncoder.Encode(verifierBytes);
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        var challenge = Base64UrlEncoder.Encode(hash);
        return new PkceChallenge(verifier, challenge);
    }

    public static string BuildAuthorizeUrl(AuthorizeParams p)
    {
        var query = new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = p.ClientId,
            ["redirect_uri"] = p.RedirectUri,
            ["scope"] = p.Scope,
            ["state"] = p.State,
            ["nonce"] = p.Nonce,
            ["code_challenge"] = p.CodeChallenge,
            ["code_challenge_method"] = p.CodeChallengeMethod,
        };
        var url = QueryHelpers.AddQueryString("/connect/authorize", query);
        return string.IsNullOrWhiteSpace(p.ExtraQuery) ? url : $"{url}&{p.ExtraQuery}";
    }

    public async Task<(HttpResponseMessage SignInPage, string SignInLocation)> StartInteractiveAuthorizeAsync(
        string authorizeUrl)
    {
        var first = await http.GetAsync(authorizeUrl);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var location = first.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/Account/SignIn", location, StringComparison.Ordinal);
        var signInPage = await http.GetAsync(location);
        Assert.Equal(HttpStatusCode.OK, signInPage.StatusCode);
        return (signInPage, location);
    }

    public async Task<(string Code, string State)> SignInAndAuthorizeAsync(
        string signInLocation,
        string signInHtml,
        string identifier,
        string password,
        string expectedRedirectPrefix)
    {
        var token = ExtractAntiforgeryToken(signInHtml);
        var returnUrl = ExtractQueryParam(signInLocation, "returnUrl");
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["returnUrl"] = returnUrl ?? string.Empty,
            ["identifier"] = identifier,
            ["password"] = password,
        });

        var postSignIn = await http.PostAsync(signInLocation, form);
        Assert.Equal(HttpStatusCode.Redirect, postSignIn.StatusCode);
        var resumeLocation = postSignIn.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/connect/authorize", resumeLocation, StringComparison.Ordinal);

        return await AuthorizeWithCookieAsync(resumeLocation, expectedRedirectPrefix);
    }

    public async Task<(string Code, string State)> ContinueAsAndAuthorizeAsync(
        string authorizeUrl,
        string expectedRedirectPrefix)
    {
        var first = await http.GetAsync(authorizeUrl);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var continueLocation = first.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/Account/ContinueAs", continueLocation, StringComparison.Ordinal);

        var continuePage = await http.GetAsync(continueLocation);
        Assert.Equal(HttpStatusCode.OK, continuePage.StatusCode);
        var html = await continuePage.Content.ReadAsStringAsync();
        var token = ExtractAntiforgeryToken(html);
        var returnUrl = ExtractQueryParam(continueLocation, "returnUrl");
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["returnUrl"] = returnUrl ?? string.Empty,
        });
        var post = await http.PostAsync("/Account/ContinueAs?handler=Continue", form);
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);
        var resumeLocation = post.Headers.Location?.OriginalString ?? string.Empty;
        Assert.StartsWith("/connect/authorize", resumeLocation, StringComparison.Ordinal);
        return await AuthorizeWithCookieAsync(resumeLocation, expectedRedirectPrefix);
    }

    public async Task<(string Code, string State)> AuthorizeWithCookieAsync(
        string authorizeUrl,
        string expectedRedirectPrefix)
    {
        var response = await http.GetAsync(authorizeUrl);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var callback = response.Headers.Location?.AbsoluteUri ?? string.Empty;
        Assert.StartsWith(expectedRedirectPrefix, callback, StringComparison.Ordinal);

        var query = QueryHelpers.ParseQuery(new Uri(callback).Query);
        var code = query["code"].ToString();
        var state = query["state"].ToString();
        Assert.False(string.IsNullOrWhiteSpace(code));
        Assert.False(string.IsNullOrWhiteSpace(state));
        return (code, state);
    }

    public async Task<TokenExchangeOutcome> RedeemCodeAsync(RedeemParams p)
    {
        var fields = new Dictionary<string, string>
        {
            ["grant_type"] = p.GrantType,
            ["code"] = p.Code,
            ["redirect_uri"] = p.RedirectUri,
            ["code_verifier"] = p.CodeVerifier,
        };
        if (!p.UseBasicAuth)
        {
            fields["client_id"] = p.ClientId;
            if (p.ClientSecret is not null)
            {
                fields["client_secret"] = p.ClientSecret;
            }
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new FormUrlEncodedContent(fields),
        };
        if (p.UseBasicAuth && p.ClientSecret is not null)
        {
            var raw = $"{Uri.EscapeDataString(p.ClientId)}:{Uri.EscapeDataString(p.ClientSecret)}";
            var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(raw));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", encoded);
        }

        using var response = await http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        return new TokenExchangeOutcome(
            response.StatusCode,
            body,
            TryGetString(root, "id_token"),
            TryGetString(root, "error"),
            TryGetString(root, "code"),
            TryGetString(root, "traceId"));
    }

    private static string? TryGetString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String ? prop.GetString() : null;

    internal static string ExtractAntiforgeryToken(string html)
    {
        var match = AntiforgeryRegex().Match(html);
        Assert.True(match.Success, "Antiforgery token missing in rendered account page.");
        return match.Groups["val"].Value;
    }

    private static string? ExtractQueryParam(string relativeUrl, string name)
    {
        var idx = relativeUrl.IndexOf('?', StringComparison.Ordinal);
        if (idx < 0)
        {
            return null;
        }

        var query = QueryHelpers.ParseQuery(relativeUrl[idx..]);
        return query.TryGetValue(name, out var val) ? val.ToString() : null;
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"(?<val>[^\"]+)\"", RegexOptions.CultureInvariant)]
    private static partial Regex AntiforgeryRegex();
}

internal sealed class ReferenceIdTokenValidator(string expectedIssuer, string repoRoot)
{
    private readonly JsonWebTokenHandler _handler = new() { MaximumTokenSizeInBytes = 1024 * 1024 };
    private readonly JsonSchema _identitySchema = JsonSchema.FromText(
        File.ReadAllText(Path.Combine(repoRoot, "src/backend/tests/contracts/v1/identity.schema.json")),
        new BuildOptions { SchemaRegistry = new SchemaRegistry() });

    public async Task<IdentityResult?> ValidateAsync(
        string idToken,
        string jwksJson,
        string expectedClientId,
        string expectedNonce)
    {
        if (!_handler.CanReadToken(idToken))
        {
            return null;
        }

        var jwt = _handler.ReadJsonWebToken(idToken);
        if (jwt.Alg != "RS256" || jwt.Typ != "JWT" || string.IsNullOrWhiteSpace(jwt.Kid))
        {
            return null;
        }

        var keySet = new JsonWebKeySet(jwksJson);
        var signingKey = keySet.GetSigningKeys().FirstOrDefault(k => k.KeyId == jwt.Kid);
        if (signingKey is null)
        {
            return null;
        }

        var parameters = new TokenValidationParameters
        {
            ValidIssuer = expectedIssuer,
            ValidAudience = expectedClientId,
            ValidTypes = ["JWT"],
            IssuerSigningKey = signingKey,
            ValidateIssuerSigningKey = true,
            ValidAlgorithms = ["RS256"],
            ClockSkew = TimeSpan.FromSeconds(60),
            TryAllIssuerSigningKeys = false,
        };
        var result = await _handler.ValidateTokenAsync(idToken, parameters);
        if (!result.IsValid)
        {
            return null;
        }

        var payloadBytes = Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload);
        using var payloadDoc = JsonDocument.Parse(payloadBytes);
        if (!_identitySchema.Evaluate(payloadDoc.RootElement).IsValid)
        {
            return null;
        }

        var parsed = JsonSerializer.Deserialize(payloadBytes, ContractJson.Default.IdentityResult);
        if (parsed is null || parsed.Nonce != expectedNonce || parsed.Exp - parsed.Iat > 300)
        {
            return null;
        }

        return parsed;
    }
}
