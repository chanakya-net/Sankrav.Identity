using System.Diagnostics;
using System.Text.Json;
using Sankrav.Identity.Infrastructure.PublicErrors;
using Sankrav.Identity.Infrastructure.Serialization;

namespace Sankrav.Identity.Host.Middleware;

public sealed class CorrelationIdMiddleware(RequestDelegate next)
{
    public const string HeaderName = "X-Correlation-Id";
    private const int MaxHeaderLength = 64;

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var incoming = context.Request.Headers[HeaderName].ToString();
        var correlationId = IsValidCorrelationId(incoming)
            ? incoming
            : Activity.Current?.TraceId.ToString() ?? Guid.NewGuid().ToString("N");

        context.TraceIdentifier = correlationId;
        context.Response.Headers[HeaderName] = correlationId;
        return next(context);
    }

    private static bool IsValidCorrelationId(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxHeaderLength)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_'))
            {
                return false;
            }
        }

        return true;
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
