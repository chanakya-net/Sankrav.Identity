using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Host.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
[Authorize(Policy = ProductServiceAuthenticationHandler.StatusPolicy)]
public sealed class ProductStatusController(
    IStatusQueryService statusQueries,
    ISnapshotService snapshots,
    IBackendSessionService backendSessions) : ControllerBase
{
    public const int MaxStatusBodyBytes = 65_536;
    public const int MaxTerminateBodyBytes = 4_096;

    [HttpPost("/api/v1/status")]
    [EnableRateLimiting("status-api")]
    [RequestSizeLimit(MaxStatusBodyBytes)]
    [Produces("application/json")]
    public async Task<IActionResult> QueryStatus(CancellationToken cancellationToken)
    {
        var product = User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value ?? string.Empty;
        var (request, parseError) = await ReadStatusRequestAsync(cancellationToken);
        if (parseError is not null)
        {
            return parseError;
        }

        var started = Stopwatch.GetTimestamp();
        var result = await statusQueries.QueryAsync(product, request!.Items, cancellationToken);
        var elapsedMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds;

        IdentityTelemetry.StatusLatencyMs.Record(
            elapsedMs,
            new KeyValuePair<string, object?>("product", product));

        if (result.IsError)
        {
            var error = result.FirstError;
            IdentityTelemetry.StatusRequestsCounter.Add(
                1,
                new KeyValuePair<string, object?>("product", product),
                new KeyValuePair<string, object?>("outcome", error.Code));
            return MapError(error);
        }

        var eval = result.Value;
        RecordStatusMetrics(product, eval);
        return await WriteStatusResponseAsync(eval, cancellationToken);
    }

    private async Task<(StatusRequest? Request, ContentResult? Error)> ReadStatusRequestAsync(
        CancellationToken cancellationToken)
    {
        if (Request.ContentLength is > MaxStatusBodyBytes)
        {
            return (null, ContractProblem(StatusCodes.Status400BadRequest, "over_limit"));
        }

        try
        {
            var request = await JsonSerializer.DeserializeAsync(
                Request.Body,
                ContractJson.Default.StatusRequest,
                cancellationToken);
            return request?.Items is null
                ? (null, ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof"))
                : (request, null);
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return (null, ContractProblem(StatusCodes.Status400BadRequest, "over_limit"));
        }
        catch (JsonException)
        {
            return (null, ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof"));
        }
    }

    private async Task<EmptyResult> WriteStatusResponseAsync(
        StatusBatchEvaluation eval,
        CancellationToken cancellationToken)
    {
        Response.Headers["X-Identity-Evaluated-At"] =
            eval.EvaluatedAtUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        Response.StatusCode = StatusCodes.Status200OK;
        Response.ContentType = "application/json; charset=utf-8";
        var payload = new StatusResponse(eval.Items);
        await JsonSerializer.SerializeAsync(
            Response.Body,
            payload,
            ContractJson.Default.StatusResponse,
            cancellationToken);
        return new EmptyResult();
    }

    private static void RecordStatusMetrics(string product, StatusBatchEvaluation eval)
    {
        IdentityTelemetry.StatusRequestsCounter.Add(
            1,
            new KeyValuePair<string, object?>("product", product),
            new KeyValuePair<string, object?>("outcome", "ok"));
        IdentityTelemetry.StatusBatchSizeHistogram.Record(
            eval.Items.Length,
            new KeyValuePair<string, object?>("product", product));
        foreach (var category in eval.InactiveCategories)
        {
            IdentityTelemetry.StatusInactiveCounter.Add(
                1,
                new KeyValuePair<string, object?>("product", product),
                new KeyValuePair<string, object?>("reason", category));
        }
    }

    [HttpGet("/api/v1/snapshot")]
    [Produces("application/json")]
    public async Task<IActionResult> GetSnapshot(
        [FromQuery] long? after,
        [FromQuery] int? limit,
        CancellationToken cancellationToken)
    {
        var product = User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value ?? string.Empty;
        if (!after.HasValue || !limit.HasValue || after.Value < 0 || limit.Value < 1)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof");
        }

        if (limit.Value > Profile.PageLimit)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "over_limit");
        }

        Response.StatusCode = StatusCodes.Status200OK;
        Response.ContentType = "application/json; charset=utf-8";
        var result = await snapshots.WriteSnapshotAsync(
            product,
            after.Value,
            limit.Value,
            Response.BodyWriter,
            cancellationToken);
        if (result.IsError)
        {
            if (!Response.HasStarted)
            {
                return MapError(result.FirstError);
            }

            return new EmptyResult();
        }

        await Response.BodyWriter.FlushAsync(cancellationToken);
        IdentityTelemetry.SnapshotPagesCounter.Add(
            1,
            new KeyValuePair<string, object?>("product", product));
        return new EmptyResult();
    }

    [HttpPost("/api/v1/sessions/terminate")]
    [RequestSizeLimit(MaxTerminateBodyBytes)]
    [Produces("application/json")]
    public async Task<IActionResult> TerminateSession(CancellationToken cancellationToken)
    {
        var product = User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value ?? string.Empty;
        Binding? binding;
        try
        {
            binding = await JsonSerializer.DeserializeAsync(
                Request.Body,
                ContractJson.Default.Binding,
                cancellationToken);
        }
        catch (JsonException)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof");
        }

        if (binding is null)
        {
            return ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof");
        }

        var result = await backendSessions.TerminateAsync(product, binding, cancellationToken);
        if (result.IsError)
        {
            return MapError(result.FirstError);
        }

        Response.StatusCode = StatusCodes.Status200OK;
        Response.ContentType = "application/json; charset=utf-8";
        var receipt = new Receipt(binding.Sid, Committed: true);
        await JsonSerializer.SerializeAsync(
            Response.Body,
            receipt,
            ContractJson.Default.Receipt,
            cancellationToken);
        return new EmptyResult();
    }

    private ContentResult MapError(ErrorOr.Error error) =>
        error.Code switch
        {
            Errors.Events.BatchLimitExceededCode => ContractProblem(StatusCodes.Status400BadRequest, "over_limit"),
            Errors.Events.SessionNotBoundCode => ContractProblem(StatusCodes.Status403Forbidden, "local_access_denied"),
            Errors.Events.ServiceUnavailableCode => UnavailableProblem(),
            _ => ContractProblem(StatusCodes.Status400BadRequest, "invalid_proof"),
        };

    private ContentResult UnavailableProblem()
    {
        Response.Headers.RetryAfter = "1";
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
