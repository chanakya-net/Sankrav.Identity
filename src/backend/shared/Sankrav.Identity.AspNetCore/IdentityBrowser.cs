using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.AspNetCore;

internal sealed class IdentityBrowser(
    IIdentityAttemptStore store,
    IIdentityProtocolClient protocol,
    IDataProtectionProvider protection,
    IOptions<IdentityClientOptions> options,
    IdentityWebRoutes routes,
    TimeProvider clock)
{
    private sealed record Challenge(
        string Digest, string ReturnPage, string Nonce, string Verifier, string State, DateTimeOffset Until, bool Fresh,
        InvitationHandoff? Invitation)
    {
        public bool RequireMfa { get; init; }
    }
    private sealed record Evidence(
        string Digest, string ReturnPage, IdentityResult? Identity, DateTimeOffset Until, InvitationHandoff? Invitation, string? Error);
    private sealed record CompletionTicket(string Handle, string Digest, DateTimeOffset Until);
    private const string Cookie = "__Host-sankrav-attempt";
    private const int Maximum = 2048;
    private static readonly JsonSerializerOptions Strict = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false
    };
    private readonly IDataProtector _protector = protection.CreateProtector(
        "Sankrav.Identity.Browser.v1", options.Value.Issuer, options.Value.ClientId, options.Value.Product, options.Value.PublicOrigin,
        options.Value.CallbackPath, options.Value.BindingGeneration.ToString(System.Globalization.CultureInfo.InvariantCulture));

    private static CookieOptions Correlation() => new()
    {
        Secure = true,
        HttpOnly = true,
        Path = "/",
        SameSite = SameSiteMode.Lax,
        MaxAge = TimeSpan.FromMinutes(5)
    };

    private static string RandomValue() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    private static string Hash(string secret) => WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
    private static bool RandomFormat(string? value) => value is { Length: 43 }
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private string? CurrentHandle(HttpContext http)
    {
        var cookie = http.Request.Cookies[Cookie];
        return RandomFormat(cookie) ? Hash(cookie!) : Unseal<CompletionTicket>(cookie)?.Handle;
    }

    internal async Task CancelAsync(HttpContext http)
    {
        if (CurrentHandle(http) is { } id)
        {
            await store.CancelAsync(id, http.RequestAborted);
        }
        http.Response.Cookies.Delete(Cookie, Correlation());
    }

    internal async Task<IResult> StartAsync(HttpContext http)
    {
        var input = await ReadAsync<StartIdentity>(http);
        if (input is null || !RandomFormat(input.TabDigest) || input.ReturnPage == "/join"
            || !routes.ReturnPages.Contains(input.ReturnPage, StringComparer.Ordinal))
        {
            return Results.BadRequest();
        }
        return await BeginAsync(http, input, null);
    }

    internal async Task<IResult> StartInvitationAsync(HttpContext http)
    {
        var input = await ReadAsync<StartInvitation>(http);
        if (input is null || !RandomFormat(input.TabDigest) || !InvitationHandoff.TryDecode(input.Handoff, out var handoff)
            || http.Request.QueryString.HasValue || options.Value.CredentialReferences.Invitations is null
            || !string.Equals(http.Request.Headers.Origin, options.Value.PublicOrigin, StringComparison.OrdinalIgnoreCase)
            || http.RequestServices.GetService<IIdentityInvitationCompletion>() == null)
        {
            return Results.BadRequest();
        }
        return await BeginAsync(http, new StartIdentity(input.TabDigest, "/join"), handoff);
    }

    private async Task<IResult> BeginAsync(HttpContext http, StartIdentity input, InvitationHandoff? invitation)
    {
        if (CurrentHandle(http) is { } previous)
        {
            await store.CancelAsync(previous, http.RequestAborted);
        }
        var handle = RandomValue();
        var now = clock.GetUtcNow();
        var request = new Challenge(
            input.TabDigest, input.ReturnPage, RandomValue(), RandomValue(), Hash("state:" + handle), now.AddMinutes(5),
            input.ForceFresh || input.SharedDevice, invitation)
        {
            RequireMfa = input.RequireMfa || invitation != null
        };
        var authorization = new AuthorizationRequest(request.State, request.Nonce, request.Verifier, request.Fresh)
        {
            Invitation = invitation != null,
            RequireMfa = request.RequireMfa,
            SharedDevice = input.SharedDevice
        };
        var uri = await protocol.CreateAuthorizationAsync(authorization, http.RequestAborted);
        await store.CreateAsync(Hash(handle), _protector.Protect(JsonSerializer.Serialize(request)), request.Until, http.RequestAborted);
        http.Response.Cookies.Append(Cookie, handle, Correlation());
        return Results.Ok(new { navigationUrl = uri.AbsoluteUri });
    }

    internal async Task<IResult> CallbackAsync(HttpContext http)
    {
        var query = http.Request.Query;
        var now = clock.GetUtcNow();
        var ct = http.RequestAborted;
        var correlation = http.Request.Cookies[Cookie];
        if (!RandomFormat(correlation) || query["state"].Count != 1
            || query["state"].ToString() != Hash("state:" + correlation)
            || query.Any(p => p.Value.Count != 1
                || p.Key is not ("code" or "state" or "iss" or "error" or "error_description" or "error_uri"))
            || query["iss"].ToString() != options.Value.Issuer)
        {
            return Redirect(http, routes.ErrorPage + "?error=identity");
        }
        var id = Hash(correlation!);
        var request = Unseal<Challenge>(await store.ClaimAsync(id, now, ct));
        if (request is null)
        {
            return Redirect(http, routes.ErrorPage + "?error=identity");
        }
        if (request.Until <= now || request.State != query["state"].ToString()
            || (request.ReturnPage == "/join") != (request.Invitation != null)
            || query.ContainsKey("error_description") && !query.ContainsKey("error"))
        {
            return Failed(http);
        }
        if (query.ContainsKey("error") || query["code"].ToString() is not { Length: > 0 and <= 4096 } code)
        {
            var reason = query.ContainsKey("code") ? "identity" : query["error"].ToString() switch
            {
                "unmet_authentication_requirements" => "mfa_enrollment",
                "contact_required" when options.Value.RequireVerifiedEmail => "contact_required",
                "server_error" or "temporarily_unavailable" => "unavailable",
                _ => "identity",
            };
            return await FailureAsync(http, id, request, reason);
        }

        IdentityResult result;
        try
        {
            var minimum = request.Fresh ? request.Until.AddMinutes(-5) : (DateTimeOffset?)null;
            var redemption = new CodeRedemption(code, request.Nonce, request.Verifier, minimum) { Invitation = request.Invitation != null };
            result = await protocol.RedeemAsync(redemption, ct);
        }
        catch (Exception ex) when (ex is IdentityClientException or HttpRequestException or TimeoutException or OperationCanceledException)
        {
            // Never retry a claimed code or expose provider diagnostics.
            var reason = ex switch
            {
                IdentityClientException { Code: "contact_required" } when options.Value.RequireVerifiedEmail => "contact_required",
                IdentityClientException { Code: "unavailable" } or IdentityClientException { StatusCode: >= 500 } => "unavailable",
                IdentityClientException => "identity",
                _ => "unavailable"
            };
            return await FailureAsync(http, id, request, reason, redemption: true);
        }
        if (request.Invitation == null && options.Value.RequireVerifiedEmail
            && (result.EmailVerified != true || string.IsNullOrWhiteSpace(result.Email)))
        {
            return await FailureAsync(http, id, request, "contact_required", redemption: true);
        }
        if (request.RequireMfa && (!result.Amr.Contains("mfa") || !result.Amr.Any(method => method is "totp" or "recovery")))
        {
            return await FailureAsync(http, id, request, "mfa_enrollment");
        }
        return await StageAsync(http, id, request, ProjectClaims(result), null);
    }

    private Task<IResult> FailureAsync(HttpContext http, string id, Challenge request, string reason, bool redemption = false)
    {
        if (http.RequestServices.GetService<IIdentityFailureCompletion>() is null)
        {
            var redirect = redemption || reason == "unavailable" ? "identity" : reason;
            return Task.FromResult(Failed(http, redirect));
        }
        return StageAsync(http, id, request, null, reason);
    }

    private async Task<IResult> StageAsync(HttpContext http, string id, Challenge request, IdentityResult? verified, string? error)
    {
        var staged = clock.GetUtcNow();
        var limit = verified is null ? request.Until : DateTimeOffset.FromUnixTimeSeconds(verified.Exp);
        var until = new[] { staged.AddSeconds(120), request.Until, limit }.Min();
        var evidence = new Evidence(request.Digest, request.ReturnPage, verified, until, error is null ? request.Invitation : null, error);
        var payload = _protector.Protect(JsonSerializer.Serialize(evidence));
        if (until <= staged || !await store.StageAsync(id, payload, until, http.RequestAborted))
        {
            return Failed(http);
        }
        var cookie = Correlation();
        cookie.SameSite = SameSiteMode.Strict;
        cookie.MaxAge = until - staged;
        var ticket = new CompletionTicket(id, request.Digest, until);
        http.Response.Cookies.Append(Cookie, _protector.Protect(JsonSerializer.Serialize(ticket)), cookie);
        return Redirect(http, routes.CompletionPage + "?complete=1");
    }

    private IdentityResult ProjectClaims(IdentityResult result)
    {
        var scopes = options.Value.Scopes;
        var email = scopes.Contains("email", StringComparer.Ordinal) && result.EmailVerified == true;
        return result with
        {
            Email = email ? result.Email : null,
            EmailVerified = email ? result.EmailVerified : null,
            Name = scopes.Contains("profile", StringComparer.Ordinal) ? result.Name : null,
            PhoneNumber = null,
            PhoneNumberVerified = null
        };
    }

    private IResult Failed(HttpContext http, string reason = "identity")
    {
        http.Response.Cookies.Delete(Cookie, Correlation());
        return Redirect(http, routes.ErrorPage + "?error=" + reason);
    }

    internal async Task<IResult> CompleteAsync(HttpContext http)
    {
        var input = await ReadAsync<CompleteIdentity>(http);
        if (input is null || !RandomFormat(input.TabSecret))
        {
            return Results.BadRequest();
        }
        var now = clock.GetUtcNow();
        var ticket = Unseal<CompletionTicket>(http.Request.Cookies[Cookie]);
        if (ticket is null || ticket.Until <= now || !CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(ticket.Digest), Encoding.UTF8.GetBytes(Hash(input.TabSecret))))
        {
            return Results.Json(new { error = "InvalidAttempt" }, statusCode: 401);
        }
        var evidence = Unseal<Evidence>(await store.TakeAsync(ticket.Handle, now, http.RequestAborted));
        http.Response.Cookies.Delete(Cookie, Correlation());
        if (evidence is null || evidence.Until <= now || !CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(evidence.Digest), Encoding.UTF8.GetBytes(Hash(input.TabSecret))))
        {
            return Results.Json(new { error = "InvalidAttempt" }, statusCode: 401);
        }
        if (evidence.Error is not null || evidence.Identity is null)
        {
            var failure = http.RequestServices.GetService<IIdentityFailureCompletion>();
            if (failure is null || evidence.Identity is not null || evidence.Invitation is not null
                || evidence.Error is not ("identity" or "mfa_enrollment" or "contact_required" or "unavailable"))
            {
                return Results.Json(new { error = "InvalidAttempt" }, statusCode: 401);
            }
            return await failure.CompleteFailureAsync(http, evidence.ReturnPage, evidence.Error, http.RequestAborted);
        }
        if (evidence.ReturnPage == "/join" || evidence.Invitation != null)
        {
            var invitation = http.RequestServices.GetService<IIdentityInvitationCompletion>();
            if (evidence.ReturnPage != "/join" || evidence.Invitation?.IsValid() != true || invitation == null
                || options.Value.CredentialReferences.Invitations is null || evidence.Identity.Iss != options.Value.Issuer
                || evidence.Identity.Aud != options.Value.ClientId)
            {
                return Results.Json(new { error = "InvalidAttempt" }, statusCode: 401);
            }
            return await invitation.CompleteInvitationAsync(http, evidence.Identity, evidence.Invitation, http.RequestAborted);
        }
        var completion = http.RequestServices.GetRequiredService<IIdentityCompletion>();
        return await completion.CompleteAsync(http, evidence.Identity, evidence.ReturnPage, http.RequestAborted);
    }

    private T? Unseal<T>(string? data) where T : class
    {
        try
        {
            return data is null ? null : JsonSerializer.Deserialize<T>(_protector.Unprotect(data));
        }
        catch (Exception ex) when (ex is JsonException or CryptographicException)
        {
            return null;
        }
    }

    private static IResult Redirect(HttpContext http, string location)
    {
        http.Response.Headers.Location = location;
        return Results.StatusCode(StatusCodes.Status303SeeOther);
    }

    private static async Task<T?> ReadAsync<T>(HttpContext http) where T : class
    {
        if (!http.Request.HasJsonContentType() || http.Request.ContentLength is <= 0 or > Maximum)
        {
            return null;
        }
        try
        {
            var buffer = new byte[Maximum + 1];
            var count = await http.Request.Body.ReadAtLeastAsync(buffer, buffer.Length, false, http.RequestAborted);
            return count > Maximum ? null : JsonSerializer.Deserialize<T>(buffer.AsSpan(0, count), Strict);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
