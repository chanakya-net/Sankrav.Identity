using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Host.Authentication;

internal sealed class SignalAdmissionFilter : IAsyncResourceFilter, IDisposable
{
    private readonly PartitionedRateLimiter<string> _products = PartitionedRateLimiter.Create<string, string>(
        product => RateLimitPartition.GetConcurrencyLimiter(product, _ => new ConcurrencyLimiterOptions
        {
            PermitLimit = 4,
            QueueLimit = 0,
        }), StringComparer.OrdinalIgnoreCase);

    public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next)
    {
        var http = context.HttpContext;
        var product = http.User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value;
        if (string.IsNullOrWhiteSpace(product))
        {
            context.Result = new ForbidResult();
            return;
        }

        using var lease = _products.AttemptAcquire(product);
        if (!lease.IsAcquired)
        {
            context.Result = Rejected(http);
            return;
        }

        await next();
    }

    internal static ContentResult Rejected(HttpContext http)
    {
        http.Response.Headers.RetryAfter = "1";
        return new ContentResult
        {
            StatusCode = StatusCodes.Status429TooManyRequests,
            ContentType = "application/json",
            Content = JsonSerializer.Serialize(new Problem("over_limit", http.TraceIdentifier), ContractJson.Default.Problem),
        };
    }

    public void Dispose() => _products.Dispose();
}
