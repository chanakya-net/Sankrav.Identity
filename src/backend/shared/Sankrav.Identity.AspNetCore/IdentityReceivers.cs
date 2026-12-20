using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.AspNetCore;

internal sealed class IdentityReceivers(
    IIdentityMessageValidator validator,
    IIdentityInbox inbox,
    IIdentityCredentialSource credentials,
    IOptions<IdentityClientOptions> settings)
{
    internal async Task<IResult> EventsAsync(HttpContext http)
    {
        if (!await AuthorizedAsync(http))
        {
            return Results.Unauthorized();
        }
        var body = await BodyAsync(http, "application/sankrav-events+jwt", 768 * 1024);
        if (body is null)
        {
            return Results.BadRequest();
        }
        var delivery = await validator.ValidateEventsAsync(body, http.RequestAborted);
        if (!await inbox.CommitAsync(delivery, http.RequestAborted))
        {
            return Results.Conflict();
        }
        return Results.Ok(new EventAcknowledgement(delivery.Events.Select(e => e.Id).ToArray()));
    }

    internal async Task<IResult> LogoutAsync(HttpContext http)
    {
        if (!await AuthorizedAsync(http))
        {
            return Results.Unauthorized();
        }
        var body = await BodyAsync(http, "application/x-www-form-urlencoded", 16384);
        if (body is null)
        {
            return Results.BadRequest();
        }
        var fields = QueryHelpers.ParseQuery(body);
        if (fields.Count != 1 || !fields.TryGetValue("logout_token", out var tokens) || tokens.Count != 1
            || tokens[0] is not { Length: > 0 } token)
        {
            return Results.BadRequest();
        }
        var logout = await validator.ValidateLogoutAsync(token, http.RequestAborted);
        return await inbox.LogoutAsync(logout, http.RequestAborted) ? Results.NoContent() : Results.Conflict();
    }

    private async Task<bool> AuthorizedAsync(HttpContext http)
    {
        var header = http.Request.Headers.Authorization;
        if (header.Count != 1 || !AuthenticationHeaderValue.TryParse(header[0], out var value)
            || !value.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase)
            || value.Parameter is not { Length: >= 32 and <= 512 } token)
        {
            return false;
        }
        var expected = await credentials.GetAsync(settings.Value.CredentialReferences.Delivery, http.RequestAborted);
        return expected is { Length: >= 32 } &&
            CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(token));
    }

    private static async Task<string?> BodyAsync(HttpContext http, string contentType, int limit)
    {
        if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var media)
            || !string.Equals(media.MediaType, contentType, StringComparison.OrdinalIgnoreCase)
            || http.Request.ContentLength is not long length || length <= 0 || length > limit)
        {
            return null;
        }
        var buffer = new byte[length];
        await http.Request.Body.ReadExactlyAsync(buffer, http.RequestAborted);
        return buffer.AsSpan().ContainsAnyExceptInRange((byte)33, (byte)126) ? null : Encoding.ASCII.GetString(buffer);
    }
}
