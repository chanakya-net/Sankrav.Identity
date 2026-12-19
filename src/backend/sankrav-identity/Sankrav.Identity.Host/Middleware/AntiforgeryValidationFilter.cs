using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.PublicErrors;

namespace Sankrav.Identity.Host.Middleware;

/// <summary>
/// Enforces CSRF antiforgery validation on all unsafe HTTP methods (POST, PUT, PATCH, DELETE)
/// unless explicitly opted out via <see cref="IgnoreAntiforgeryTokenAttribute"/> for non-cookie endpoints.
/// </summary>
public sealed class AntiforgeryValidationFilter(IAntiforgery antiforgery) : IAsyncAuthorizationFilter
{
    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (IsSafeMethod(context.HttpContext.Request.Method))
        {
            return;
        }

        if (HasIgnoreAttribute(context))
        {
            return;
        }

        try
        {
            await antiforgery.ValidateRequestAsync(context.HttpContext);
        }
        catch (AntiforgeryValidationException)
        {
            var payload = new PublicError(
                StatusCodes.Status400BadRequest,
                Errors.Platform.AntiforgeryInvalidCode,
                "Invalid or missing antiforgery token.",
                context.HttpContext.TraceIdentifier);
            context.Result = new ObjectResult(payload)
            {
                StatusCode = StatusCodes.Status400BadRequest,
            };
        }
    }

    private static bool IsSafeMethod(string method) =>
        HttpMethods.IsGet(method)
        || HttpMethods.IsHead(method)
        || HttpMethods.IsOptions(method)
        || HttpMethods.IsTrace(method);

    private static bool HasIgnoreAttribute(AuthorizationFilterContext context)
    {
        foreach (var metadata in context.ActionDescriptor.EndpointMetadata)
        {
            if (metadata is IgnoreAntiforgeryTokenAttribute)
            {
                return true;
            }
        }

        return false;
    }
}
