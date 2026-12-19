using ErrorOr;
using Sankrav.Identity.Application.Features.Health.Queries.GetReadiness;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Host.Extensions;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.PublicErrors;
using Sankrav.Identity.Infrastructure.Serialization;
using Wolverine;

namespace Sankrav.Identity.Host.Endpoints;

public static class HealthEndpoints
{
    public static void UseHealthBranch(WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.Map("/health", healthApp =>
        {
            healthApp.UseRouting();
            healthApp.UseEndpoints(Map);
        });
    }

    public static void Map(IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        endpoints.MapGet("/live", HandleLive);
        endpoints.MapGet("/ready", HandleReadyAsync);
    }

    public static IResult HandleLive(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return Results.Json(
            new LivenessPayload("live", "host", clock.GetUtcNow()),
            IdentityJsonContext.Default.LivenessPayload);
    }

    public static async Task<IResult> HandleReadyAsync(
        IMessageBus bus,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(bus);
        ArgumentNullException.ThrowIfNull(context);

        IdentityTelemetry.ReadinessChecksCounter.Add(1);
        var result = await bus.InvokeAsync<ErrorOr<ReadinessSnapshot>>(
            new GetReadinessQuery(),
            cancellationToken);

        // Return a minimal public readiness envelope without disclosing migration IDs or internals.
        return result.Match(
            snapshot => Results.Json(
                new PublicReadinessPayload("ready", snapshot.Component),
                IdentityJsonContext.Default.PublicReadinessPayload),
            errors =>
            {
                var statusCode = errors.Count > 0 ? errors[0].ToHttpStatusCode() : StatusCodes.Status503ServiceUnavailable;
                var code = errors.Count > 0 ? errors[0].Code : SafeErrorFactory.UnexpectedCode;
                var desc = errors.Count > 0 ? errors[0].Description : "Readiness check failed.";
                return Results.Json(
                    new PublicError(statusCode, code, desc, context.TraceIdentifier),
                    IdentityJsonContext.Default.PublicError,
                    statusCode: statusCode);
            });
    }
}
