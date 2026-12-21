using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sankrav.Identity.Application.Invitations;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
[Authorize(Policy = ProductServiceAuthenticationHandler.InvitationPolicy)]
[RequestSizeLimit(4096)]
[Route("/api/v1/invitations")]
public sealed class ProductInvitationsController(IProductInvitationService invitations) : ControllerBase
{
    [HttpPost("register")]
    public Task<IActionResult> Register(CancellationToken ct) =>
        ProcessAsync(ContractJson.Default.RegisterInvitation, ContractJson.Default.InvitationStatus, invitations.RegisterAsync, ct);

    [HttpPost("cancel-offer")]
    public Task<IActionResult> CancelOffer(CancellationToken ct) =>
        ProcessAsync(ContractJson.Default.InvitationReference, ContractJson.Default.InvitationStatus, invitations.CancelOfferAsync, ct);

    [HttpPost("cancel")]
    public Task<IActionResult> Cancel(CancellationToken ct) =>
        ProcessAsync(ContractJson.Default.InvitationLookup, ContractJson.Default.InvitationStatus, invitations.CancelAsync, ct);

    [HttpPost("status")]
    public Task<IActionResult> Status(CancellationToken ct) =>
        ProcessAsync(ContractJson.Default.InvitationLookup, ContractJson.Default.InvitationStatus, invitations.StatusAsync, ct);

    [HttpPost("resolve")]
    public Task<IActionResult> Resolve(CancellationToken ct) =>
        ProcessAsync(ContractJson.Default.ResolveInvitation, ContractJson.Default.InvitationEvidence, invitations.ResolveAsync, ct);

    private async Task<IActionResult> ProcessAsync<TRequest, TResponse>(
        JsonTypeInfo<TRequest> input,
        JsonTypeInfo<TResponse> output,
        Func<string, string, TRequest, CancellationToken, Task<TResponse?>> operation,
        CancellationToken ct) where TRequest : class where TResponse : class
    {
        Response.Headers.CacheControl = "no-store";
        var product = User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value;
        var client = User.FindFirst(ProductServiceAuthenticationHandler.InvitationClientClaim)?.Value;
        if (string.IsNullOrEmpty(product) || string.IsNullOrEmpty(client))
        {
            return Unauthorized();
        }
        if (!Request.HasJsonContentType() || Request.ContentLength is > 4096 || Request.QueryString.HasValue)
        {
            return BadRequest();
        }
        TRequest? request;
        try
        {
            var buffer = new byte[4097];
            var count = await Request.Body.ReadAtLeastAsync(buffer, buffer.Length, false, ct);
            request = count > 4096 ? null : JsonSerializer.Deserialize(buffer.AsSpan(0, count), input);
        }
        catch (Exception error) when (error is JsonException or BadHttpRequestException)
        {
            return BadRequest();
        }
        if (request == null || !Valid(request))
        {
            return BadRequest();
        }
        TResponse? result;
        Response.ContentType = "application/json; charset=utf-8";
        try
        {
            result = await operation(product, client, request, ct);
        }
        catch (InvitationThrottledException)
        {
            Response.StatusCode = StatusCodes.Status429TooManyRequests;
            Response.Headers.RetryAfter = "60";
            await JsonSerializer.SerializeAsync(
                Response.Body,
                new Problem("unavailable", HttpContext.TraceIdentifier),
                ContractJson.Default.Problem,
                ct);
            return new EmptyResult();
        }
        if (result == null)
        {
            Response.StatusCode = StatusCodes.Status409Conflict;
            await JsonSerializer.SerializeAsync(
                Response.Body,
                new Problem("invalid_proof", HttpContext.TraceIdentifier),
                ContractJson.Default.Problem,
                ct);
        }
        else
        {
            await JsonSerializer.SerializeAsync(Response.Body, result, output, ct);
        }
        return new EmptyResult();
    }

    private static bool Valid<T>(T request) => request switch
    {
        RegisterInvitation input => input.Offer.IsValid() && input.ReturnKey == "join"
            && input.Email.Length is > 0 and <= 254 && !input.Email.Any(char.IsControl),
        InvitationReference input => input.IsValid(),
        InvitationLookup input => input.IsValid(),
        ResolveInvitation input => input.Handoff.IsValid() && input.SecurityRevision > 0
            && input.Subject.Length is > 0 and <= 128 && input.Sid.Length is > 0 and <= 128
            && !input.Subject.Any(char.IsControl) && !input.Sid.Any(char.IsControl),
        _ => false
    };
}
