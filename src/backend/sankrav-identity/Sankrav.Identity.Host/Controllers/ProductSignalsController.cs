using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Host.Controllers;

[ApiController]
[Microsoft.AspNetCore.RateLimiting.EnableRateLimiting("product-signals")]
[ServiceFilter(typeof(SignalAdmissionFilter))]
[IgnoreAntiforgeryToken]
[Authorize(Policy = ProductServiceAuthenticationHandler.SignalPolicy)]
public sealed class ProductSignalsController(ISignalService signals) : ControllerBase
{
    public const int MaxSignalBodyBytes = 8_192;

    [HttpPost("/api/v1/signals")]
    [RequestSizeLimit(MaxSignalBodyBytes)]
    [Produces("application/json")]
    public async Task<IActionResult> ReceiveSignal(CancellationToken cancellationToken)
    {
        var product = User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value ?? string.Empty;
        if (Request.ContentLength is > MaxSignalBodyBytes)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "over_limit");
        }

        Signal? signal;
        try
        {
            signal = await JsonSerializer.DeserializeAsync(
                Request.Body,
                ContractJson.Default.Signal,
                cancellationToken);
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "over_limit");
        }
        catch (JsonException)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof");
        }

        if (signal is null)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof");
        }

        var result = await signals.ProcessAsync(product, signal, cancellationToken);
        if (result.IsError)
        {
            var err = result.FirstError;
            IdentityTelemetry.SignalsCounter.Add(
                1,
                new KeyValuePair<string, object?>("product", product),
                new KeyValuePair<string, object?>("type", signal.Type is "LinkEstablished" or "ApplicationDisconnect"
                    or "ProtectedBusinessHistoryEstablished" or "ReviewStatus" ? signal.Type : "unknown"),
                new KeyValuePair<string, object?>("outcome", err.Code));
            return MapError(err);
        }

        IdentityTelemetry.SignalsCounter.Add(
            1,
            new KeyValuePair<string, object?>("product", product),
            new KeyValuePair<string, object?>("type", signal.Type),
            new KeyValuePair<string, object?>("outcome", "committed"));

        Response.StatusCode = StatusCodes.Status200OK;
        Response.ContentType = "application/json; charset=utf-8";
        await JsonSerializer.SerializeAsync(
            Response.Body,
            result.Value,
            ContractJson.Default.Receipt,
            cancellationToken);
        return new EmptyResult();
    }

    [HttpPost("/api/v2/review-responses")]
    [RequestSizeLimit(MaxSignalBodyBytes)]
    [Produces("application/json")]
    public async Task<IActionResult> ReceiveReview(CancellationToken cancellationToken)
    {
        if (Request.ContentLength is > MaxSignalBodyBytes)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "over_limit");
        }
        ProductReviewResponse? input;
        try
        {
            input = await JsonSerializer.DeserializeAsync<ProductReviewResponse>(
                Request.Body, StrictReviewJson, cancellationToken);
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "over_limit");
        }
        catch (JsonException)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof");
        }
        if (input is null)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof");
        }
        var product = User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value ?? string.Empty;
        var result = await signals.ProcessReviewAsync(product, input, cancellationToken);
        IdentityTelemetry.SignalsCounter.Add(
            1,
            new KeyValuePair<string, object?>("product", product),
            new KeyValuePair<string, object?>("type", "ReviewStatus"),
            new KeyValuePair<string, object?>("outcome", result.IsError ? result.FirstError.Code : "committed"));
        if (result.IsError)
        {
            return MapError(result.FirstError);
        }
        Response.ContentType = "application/json; charset=utf-8";
        await JsonSerializer.SerializeAsync(Response.Body, result.Value, ContractJson.Default.Receipt, cancellationToken);
        return new EmptyResult();
    }

    private static readonly JsonSerializerOptions StrictReviewJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
    };

    private ContentResult MapError(ErrorOr.Error error) =>
        error.Code switch
        {
            Errors.Events.SignalNotLinkedCode => ContractProblem(StatusCodes.Status403Forbidden, "local_access_denied"),
            Errors.Events.SignalConflictCode => ContractProblem(StatusCodes.Status409Conflict, "invalid_proof"),
            Errors.Events.SignalThrottledCode => SignalAdmissionFilter.Rejected(HttpContext),
            Errors.Events.SignalCapacityCode => UnavailableProblem("300"),
            Errors.Events.ServiceUnavailableCode => UnavailableProblem(),
            _ => ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof"),
        };

    private ContentResult UnavailableProblem(string delay = "1")
    {
        Response.Headers.RetryAfter = delay;
        return ContractProblem(StatusCodes.Status503ServiceUnavailable, "unavailable");
    }

    private ContentResult ContractProblem(int statusCode, string code)
    {
        var json = JsonSerializer.Serialize(
            new Problem(code, HttpContext.TraceIdentifier),
            ContractJson.Default.Problem);
        return new ContentResult
        {
            StatusCode = statusCode,
            ContentType = "application/json; charset=utf-8",
            Content = json,
        };
    }
}
