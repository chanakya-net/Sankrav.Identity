using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Oidc;

internal sealed record LogoutIntent(Guid Account, string Sid, string? Client, string? Redirect, string? State);

[JsonSerializable(typeof(LogoutIntent))]
internal sealed partial class LogoutJson : JsonSerializerContext;

public sealed class LogoutFlow(IDataProtectionProvider protection, IClientRegistryReader registry, ISessionService sessions)
{
    private ITimeLimitedDataProtector Protector(string purpose) =>
        protection.CreateProtector("Identity.BrowserLogout.v1", purpose).ToTimeLimitedDataProtector();

    internal string Protect(LogoutIntent intent, string purpose) =>
        Protector(purpose).Protect(JsonSerializer.Serialize(intent, LogoutJson.Default.LogoutIntent), TimeSpan.FromMinutes(5));

    internal LogoutIntent? Read(string? value, string purpose)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 12000)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(Protector(purpose).Unprotect(value), LogoutJson.Default.LogoutIntent);
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }

    internal async Task<bool> AllowedAsync(LogoutIntent intent, CancellationToken ct)
    {
        if (intent.Client is null)
        {
            return intent.Redirect is null;
        }

        var client = await registry.FindByClientIdAsync(intent.Client, ct);
        return client is { Disabled: false } && (intent.Redirect is null || client.HasLogoutUri(intent.Redirect));
    }

    internal async Task<int> RevokeAsync(HttpContext http, LogoutIntent intent, string? origin)
    {
        var result = await sessions.SignOutSessionAsync(
            intent.Account, intent.Sid, "sign_out_here", http.RequestAborted, origin, origin is null ? null : intent.Client);
        if (result.IsError && result.FirstError != Domain.Common.Errors.Errors.Portal.SessionNotFound)
        {
            return 503;
        }
        if (result.IsError && origin is not null)
        {
            return 409;
        }

        PortalProtectedTokens.ClearSignInState(http);
        await http.SignOutAsync(IdentityConstants.ApplicationScheme);
        return 200;
    }

    internal static Microsoft.AspNetCore.Mvc.ContentResult Failure(HttpContext http, int status)
    {
        var code = status == 503 ? ProtocolErrorMapper.Unavailable : ProtocolErrorMapper.InvalidProof;
        return new Microsoft.AspNetCore.Mvc.ContentResult
        {
            Content = ApplyAuthorizeErrorPageHandler.BuildErrorHtml(code, http.TraceIdentifier),
            ContentType = "text/html; charset=utf-8",
            StatusCode = status,
        };
    }

    internal string Completion(LogoutIntent intent) =>
        QueryHelpers.AddQueryString("/connect/logout", new Dictionary<string, string?>
        {
            ["client_id"] = intent.Client,
            ["post_logout_redirect_uri"] = intent.Redirect,
            ["state"] = intent.State,
            ["completion"] = Protect(intent, "complete"),
        });
}
