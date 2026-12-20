using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Services;

/// <summary>
/// Serves the pinned-issuer OIDC discovery document from a pre-serialized UTF-8 byte cache
/// (0 database round trips per Stage 2 PM10), automatically invalidating whenever issuer or
/// signing/encryption key configuration changes.
/// </summary>
public sealed class CachedDiscoveryDocumentService : IDisposable
{
    private readonly IOptionsMonitor<IdentityPlatformOptions> _platformOptions;
    private readonly IDisposable? _platformChangeToken;
    private readonly IDisposable? _secretChangeToken;
    private readonly Lock _gate = new();
    private byte[]? _cachedBytes;
    private string? _cachedIssuer;

    public CachedDiscoveryDocumentService(
        IOptionsMonitor<IdentityPlatformOptions> platformOptions,
        IOptionsMonitor<SecretStoreOptions> secretOptions)
    {
        ArgumentNullException.ThrowIfNull(platformOptions);
        ArgumentNullException.ThrowIfNull(secretOptions);
        _platformOptions = platformOptions;
        _platformChangeToken = platformOptions.OnChange(_ => Invalidate());
        _secretChangeToken = secretOptions.OnChange(_ => Invalidate());
    }

    public ReadOnlyMemory<byte> GetDocumentBytes()
    {
        var rawIssuer = _platformOptions.CurrentValue.IssuerUri;
        lock (_gate)
        {
            if (_cachedBytes is not null && string.Equals(_cachedIssuer, rawIssuer, StringComparison.Ordinal))
            {
                return _cachedBytes;
            }

            var issuerResult = IssuerUri.Create(rawIssuer);
            if (issuerResult.IsError)
            {
                throw new InvalidOperationException(issuerResult.FirstError.Description);
            }

            var issuer = issuerResult.Value.Value.AbsoluteUri.TrimEnd('/');
            var payload = BuildDocumentJson(issuer);
            _cachedBytes = Encoding.UTF8.GetBytes(payload);
            _cachedIssuer = rawIssuer;
            return _cachedBytes;
        }
    }

    public void Invalidate()
    {
        lock (_gate)
        {
            _cachedBytes = null;
            _cachedIssuer = null;
        }
    }

    public void Dispose()
    {
        _platformChangeToken?.Dispose();
        _secretChangeToken?.Dispose();
    }

    private static string BuildDocumentJson(string issuer)
    {
        using var stream = new MemoryStream(1024);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("issuer", issuer);
            writer.WriteBoolean("authorization_response_iss_parameter_supported", true);
            writer.WriteString("authorization_endpoint", $"{issuer}/connect/authorize");
            writer.WriteString("token_endpoint", $"{issuer}/connect/token");
            writer.WriteString("end_session_endpoint", $"{issuer}/connect/logout");
            writer.WriteString("jwks_uri", $"{issuer}/.well-known/jwks");
            WriteStringArray(writer, "response_types_supported", ["code"]);
            WriteStringArray(writer, "grant_types_supported", ["authorization_code"]);
            WriteStringArray(writer, "code_challenge_methods_supported", ["S256"]);
            WriteStringArray(writer, "id_token_signing_alg_values_supported", ["RS256"]);
            WriteStringArray(writer, "subject_types_supported", ["public"]);
            WriteStringArray(writer, "scopes_supported", ["openid", "profile", "email", "phone"]);
            WriteStringArray(
                writer,
                "token_endpoint_auth_methods_supported",
                ["client_secret_basic", "client_secret_post", "none"]);
            WriteStringArray(
                writer,
                "claims_supported",
                [
                    "sub", "sid", "auth_time", "amr", "security_revision",
                    "name", "email", "email_verified", "phone_number", "phone_number_verified",
                ]);
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static void WriteStringArray(Utf8JsonWriter writer, string name, string[] values)
    {
        writer.WriteStartArray(name);
        foreach (var value in values)
        {
            writer.WriteStringValue(value);
        }

        writer.WriteEndArray();
    }
}
