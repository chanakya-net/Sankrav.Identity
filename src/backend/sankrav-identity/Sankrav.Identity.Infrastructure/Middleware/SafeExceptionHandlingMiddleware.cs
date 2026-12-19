using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using System.Text.Json;
using Sankrav.Identity.Infrastructure.PublicErrors;
using Sankrav.Identity.Infrastructure.Serialization;

namespace Sankrav.Identity.Infrastructure.Middleware;

public sealed class CorrelationIdMiddleware(RequestDelegate next)
{
    public const string HeaderName = "X-Correlation-Id";

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var correlationId = Guid.NewGuid().ToString("N");
        context.TraceIdentifier = correlationId;
        context.Response.Headers[HeaderName] = correlationId;
        using var scope = Serilog.Context.LogContext.PushProperty("CorrelationId", correlationId);
        await next(context);
    }
}

public sealed class SafeExceptionHandlingMiddleware(
    RequestDelegate next,
    ISafeErrorFactory errorFactory,
    ILogger<SafeExceptionHandlingMiddleware> logger)
{
    private static readonly Action<ILogger, string, string, Exception?> LogHandledFailure =
        LoggerMessage.Define<string, string>(
            LogLevel.Warning,
            new EventId(1001, "SafeExceptionHandled"),
            "Request failed with exception type {ExceptionType}. TraceId={TraceId}");

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        try
        {
            await next(context);
        }
#pragma warning disable CA1031 // Terminal HTTP exception boundary converts any unhandled exception to a safe PublicError.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            if (context.RequestAborted.IsCancellationRequested)
            {
                if (ex is not OperationCanceledException)
                {
                    LogHandledFailure(logger, ex.GetType().Name, context.TraceIdentifier, null);
                }

                return;
            }

            if (context.Response.HasStarted)
            {
                throw;
            }

            var traceId = context.TraceIdentifier;
            LogHandledFailure(logger, ex.GetType().Name, traceId, null);

            var problem = errorFactory.Create(ex, traceId);
            context.Response.StatusCode = problem.Status;
            context.Response.ContentType = "application/problem+json";
            await JsonSerializer.SerializeAsync(
                context.Response.Body,
                problem,
                IdentityJsonContext.Default.PublicError,
                context.RequestAborted);
        }
    }
}
