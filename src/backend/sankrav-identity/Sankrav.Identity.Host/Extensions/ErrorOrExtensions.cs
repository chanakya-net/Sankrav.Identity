using ErrorOr;
using Microsoft.AspNetCore.Mvc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.PublicErrors;

namespace Sankrav.Identity.Host.Extensions;

public static class ErrorOrExtensions
{
    public static IActionResult ToActionResult<T>(
        this ErrorOr<T> errorOr,
        string traceId,
        Func<T, IActionResult> onValue)
    {
        ArgumentNullException.ThrowIfNull(onValue);
        return errorOr.Match(
            onValue,
            errors => errors.ToProblemResult(traceId));
    }

    public static IActionResult ToProblemResult(this IReadOnlyList<Error> errors, string traceId)
    {
        ArgumentNullException.ThrowIfNull(errors);
        var safeTraceId = string.IsNullOrWhiteSpace(traceId) ? "unavailable" : traceId;
        if (errors.Count == 0)
        {
            var fallback = new PublicError(
                StatusCodes.Status500InternalServerError,
                SafeErrorFactory.UnexpectedCode,
                "An unexpected error occurred.",
                safeTraceId);
            return new ObjectResult(fallback) { StatusCode = fallback.Status };
        }

        var first = errors[0];
        var statusCode = first.ToHttpStatusCode();
        var fieldErrors = first.Type == ErrorType.Validation
            ? errors.Select(e => new PublicFieldError(e.Code, e.Description)).ToList()
            : null;

        var payload = new PublicError(
            statusCode,
            first.Code,
            first.Description,
            safeTraceId,
            fieldErrors);

        return new ObjectResult(payload) { StatusCode = statusCode };
    }

    public static int ToHttpStatusCode(this Error error)
    {
        if (error.Code is Errors.Platform.DatabaseUnavailableCode
            or Errors.Platform.SchemaVersionMismatchCode
            or Errors.Platform.SecretStoreUnavailableCode
            or Errors.Platform.KeyRingUnavailableCode
            or Errors.Platform.SigningKeyUnavailableCode
            or Errors.Delivery.SinkUnavailableCode
            or Errors.Delivery.ChannelDisabledCode
            or Errors.Oidc.ClientDisabledCode)
        {
            return StatusCodes.Status503ServiceUnavailable;
        }

        return error.Type switch
        {
            ErrorType.Validation => StatusCodes.Status400BadRequest,
            ErrorType.Unauthorized => StatusCodes.Status401Unauthorized,
            ErrorType.Forbidden => StatusCodes.Status403Forbidden,
            ErrorType.NotFound => StatusCodes.Status404NotFound,
            ErrorType.Conflict => StatusCodes.Status409Conflict,
            _ => StatusCodes.Status500InternalServerError,
        };
    }
}
