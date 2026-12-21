using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client;

internal sealed class IdentityProtocolClient(
    IdentityHttp http, DiscoveryCache discovery, TokenValidation tokens,
    IOptions<IdentityClientOptions> options, IIdentityCredentialSource credentialSource) : IIdentityProtocolClient
{
    public async Task<Uri> CreateAuthorizationAsync(AuthorizationRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!TokenValidation.ValidText(request.State) || !TokenValidation.ValidText(request.Nonce) || !ValidVerifier(request.CodeVerifier))
        {
            throw new IdentityClientException("invalid_proof");
        }
        var metadata = await discovery.GetAsync(cancellationToken);
        var cfg = options.Value;
        var message = new OpenIdConnectMessage
        {
            IssuerAddress = metadata.AuthorizationEndpoint,
            ClientId = cfg.ClientId,
            RedirectUri = cfg.CallbackUri.AbsoluteUri,
            Scope = request.Invitation ? "openid" : string.Join(' ', cfg.Scopes),
            ResponseType = OpenIdConnectResponseType.Code,
            State = request.State,
            Nonce = request.Nonce,
        };
        if (cfg.RequiredMethods.Length > 0)
        {
            message.AcrValues = string.Join(' ', cfg.RequiredMethods);
        }
        if (request.RequireMfa || request.Invitation)
        {
            message.AcrValues = string.Join(' ', cfg.RequiredMethods.Append("mfa").Distinct(StringComparer.Ordinal));
            message.SetParameter("require_mfa", "true");
        }
        if (cfg.RequireVerifiedEmail && !request.Invitation)
        {
            message.SetParameter("required_verified_email", "true");
        }
        if (request.SharedDevice)
        {
            message.SetParameter("shared_device", "true");
        }
        message.SetParameter("code_challenge", Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(request.CodeVerifier))));
        message.SetParameter("code_challenge_method", "S256");
        if (request.ForceFresh || request.SharedDevice)
        {
            message.Prompt = "login";
            message.MaxAge = "0";
        }
        return new Uri(message.CreateAuthenticationRequestUrl());
    }

    public async Task<IdentityResult> RedeemAsync(CodeRedemption request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!TokenValidation.ValidText(request.Code, 4096) || !TokenValidation.ValidText(request.Nonce)
            || !ValidVerifier(request.CodeVerifier))
        {
            throw new IdentityClientException("invalid_proof");
        }

        var metadata = await discovery.GetAsync(cancellationToken);
        var cfg = options.Value;
        var secret = await credentialSource.GetAsync(cfg.CredentialReferences.Redemption, cancellationToken);
        if (string.IsNullOrWhiteSpace(secret) || secret.Length > 4096 || secret.Any(char.IsControl))
        {
            throw new IdentityClientException("invalid_client");
        }
        using var message = new HttpRequestMessage(HttpMethod.Post, metadata.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = cfg.ClientId,
                ["client_secret"] = secret,
                ["redirect_uri"] = cfg.CallbackUri.AbsoluteUri,
                ["code"] = request.Code,
                ["code_verifier"] = request.CodeVerifier,
            }),
        };
        var response = await http.SendAsync(message, 65_536, cancellationToken);
        var compact = ReadIdToken(response.Body);
        var facts = await tokens.ValidateAsync(compact, "JWT", cfg.ClientId, ContractJson.Default.IdentityResult, cancellationToken);
        if (!ValidIdentity(facts, request, cfg))
        {
            throw new IdentityClientException("invalid_token");
        }
        if (cfg.RequireVerifiedEmail && (string.IsNullOrWhiteSpace(facts.Email) || facts.EmailVerified != true))
        {
            throw new IdentityClientException("contact_required");
        }
        if (request.Invitation && (facts.Name != null || facts.Email != null || facts.EmailVerified != null
                || !facts.Amr.Contains("mfa") || !facts.Amr.Any(m => m is "totp" or "recovery"))
            || !ValidEmail(facts, cfg))
        {
            throw new IdentityClientException("invalid_token");
        }
        return facts;
    }

    private bool ValidIdentity(IdentityResult facts, CodeRedemption request, IdentityClientOptions cfg) =>
        facts.Iss == cfg.Issuer && facts.Aud == cfg.ClientId && facts.Nonce == request.Nonce
        && TokenValidation.ValidText(facts.Sub) && TokenValidation.ValidText(facts.Sid)
        && facts.SecurityRevision > 0 && tokens.ValidTimes(facts.Iat, facts.Exp)
        && facts.AuthTime > 0 && facts.AuthTime <= facts.Iat
        && (request.MinimumAuthTimeUtc is null || facts.AuthTime >= request.MinimumAuthTimeUtc.Value.ToUnixTimeSeconds() - 60)
        && facts.Amr is { Length: > 0 and <= 8 } && facts.Amr.All(x => TokenValidation.ValidText(x))
        && cfg.RequiredMethods.All(method => facts.Amr.Contains(method, StringComparer.Ordinal))
        && facts.PhoneNumber is null && facts.PhoneNumberVerified is null
        && (facts.Name is null || cfg.Scopes.Contains("profile", StringComparer.Ordinal)
            && TokenValidation.ValidText(facts.Name, 256) && !string.IsNullOrWhiteSpace(facts.Name));

    private static bool ValidEmail(IdentityResult facts, IdentityClientOptions cfg)
    {
        if (facts.Email is null && facts.EmailVerified is null)
        {
            return !cfg.RequireVerifiedEmail;
        }
        return cfg.Scopes.Contains("email", StringComparer.Ordinal) && facts.EmailVerified == true
            && TokenValidation.ValidText(facts.Email, 320) && !facts.Email!.Any(char.IsWhiteSpace)
            && System.Net.Mail.MailAddress.TryCreate(facts.Email, out var address)
            && string.Equals(address.Address, facts.Email, StringComparison.Ordinal);
    }

    private static string ReadIdToken(byte[] bytes)
    {
        try
        {
            using var json = IdentityHttp.Parse(bytes);
            if (json.RootElement.ValueKind == JsonValueKind.Object && !json.RootElement.TryGetProperty("error", out _)
                && !json.RootElement.TryGetProperty("refresh_token", out _) && json.RootElement.TryGetProperty("id_token", out var token)
                && token.ValueKind == JsonValueKind.String && token.GetString() is { Length: > 0 } compact)
            {
                return compact;
            }
        }
        catch (JsonException)
        {
            // Do not disclose the token response.
        }
        throw new IdentityClientException("invalid_response");
    }

    private static bool ValidVerifier(string? value) => value is { Length: >= 43 and <= 128 }
        && value.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.' or '~');
}
