using FluentValidation;
using FluentValidation.Results;

namespace Sankrav.Identity.Infrastructure.PublicErrors;

public sealed record PublicFieldError(string Code, string Description);

public sealed record PublicError(
    int Status,
    string Code,
    string Title,
    string TraceId,
    IReadOnlyList<PublicFieldError>? Errors = null)
{
    public string Type => $"https://httpstatuses.com/{Status}";
}

public interface ISafeErrorFactory
{
    PublicError Create(Exception exception, string traceId);
}

public sealed class SafeErrorFactory : ISafeErrorFactory
{
    public const string UnexpectedCode = "Internal.Unexpected";
    public const string ValidationCode = "Validation.Failed";
    public const string InvalidRequestCode = "Request.Invalid";
    public const string UnauthorizedCode = "Auth.Unauthorized";

    private const int MinimumEchoLength = 4;
    private const string GenericFieldMessage = "The value is not valid.";

    public PublicError Create(Exception exception, string traceId)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var safeTraceId = string.IsNullOrWhiteSpace(traceId) ? "unavailable" : traceId;

        return exception switch
        {
            ValidationException validation => new PublicError(
                400,
                ValidationCode,
                "One or more validation errors occurred.",
                safeTraceId,
                [.. validation.Errors.Select(ToFieldError)]),
            ArgumentException => new PublicError(
                400,
                InvalidRequestCode,
                "The request is invalid.",
                safeTraceId),
            UnauthorizedAccessException => new PublicError(
                401,
                UnauthorizedCode,
                "Unauthorized.",
                safeTraceId),
            _ => new PublicError(
                500,
                UnexpectedCode,
                "An unexpected error occurred.",
                safeTraceId),
        };
    }

    private static PublicFieldError ToFieldError(ValidationFailure failure) =>
        new(
            failure.PropertyName,
            EchoesAttemptedValue(failure) ? GenericFieldMessage : failure.ErrorMessage);

    private static bool EchoesAttemptedValue(ValidationFailure failure) =>
        failure.AttemptedValue is string { Length: >= MinimumEchoLength } attempted
        && failure.ErrorMessage.Contains(attempted, StringComparison.Ordinal);
}
