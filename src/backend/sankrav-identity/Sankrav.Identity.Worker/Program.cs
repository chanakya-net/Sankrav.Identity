using Sankrav.Identity.Infrastructure.Delivery;
using Sankrav.Identity.Application.Common.Interfaces;
using ErrorOr;
using JasperFx;
using Sankrav.Identity.Application;
using Sankrav.Identity.Application.Features.Health.Queries.GetReadiness;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Infrastructure;
using Sankrav.Identity.Infrastructure.Messaging;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.PublicErrors;
using Sankrav.Identity.Infrastructure.Serialization;
using Sankrav.Identity.Worker.Extensions;
using Sankrav.Identity.Worker.Services;
using Wolverine;

namespace Sankrav.Identity.Worker;

public sealed class Program
{
    public static async Task<int> Main(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        await using var app = BuildApplication(args);
        if (args.Length > 0 && string.Equals(args[0], "codegen", StringComparison.OrdinalIgnoreCase))
        {
            return await app.RunJasperFxCommands(args);
        }

        await app.RunAsync();
        return 0;
    }

    public static WebApplication BuildApplication(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        builder.AddWorkerLogging();
        builder.Services.AddApplication();
        builder.Services.AddInfrastructure(builder.Configuration, builder.Environment, DatabaseRoleKind.WorkerRuntime);
        builder.Services.AddScoped<IDeliveryOutboxProcessor, AccountDelivery>();
        builder.Services.AddSingleton<DeliveryLoopWorker>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<DeliveryLoopWorker>());
        builder.Services.AddSingleton<EventDeliveryWorkerService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<EventDeliveryWorkerService>());
        builder.Services.AddSankravIdentityWolverine(
            typeof(Program).Assembly,
            builder.Environment,
            opts =>
            {
                opts.Discovery.IncludeAssembly(typeof(Sankrav.Identity.Application.DependencyInjection).Assembly);
            });

        var app = builder.Build();
        IdentityTelemetry.DeploymentMarkersCounter.Add(1);
        app.UseMiddleware<Infrastructure.Middleware.CorrelationIdMiddleware>();
        app.UseMiddleware<Infrastructure.Middleware.SecurityHeadersMiddleware>();
        app.UseMiddleware<Infrastructure.Middleware.SafeExceptionHandlingMiddleware>();
        MapHealthRoutes(app);
        return app;
    }

    private static void MapHealthRoutes(WebApplication app)
    {
        app.MapGet("/health/live", (TimeProvider clock) =>
            Results.Json(
                new LivenessPayload("live", "worker", clock.GetUtcNow()),
                IdentityJsonContext.Default.LivenessPayload));

        // An unavailable setting must remain observable without removing a worker
        // that can still drain urgent events with the last valid schedule.
        app.MapGet("/health/event-delivery", (EventDeliveryWorkerService delivery) =>
        {
            var health = delivery.SettingHealth;
            var code = health == "healthy" ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable;
            return Results.Text(health, statusCode: code);
        });

        app.MapGet("/health/ready", async (
            IMessageBus bus,
            EventDeliveryWorkerService delivery,
            HttpContext context,
            CancellationToken cancellationToken) =>
        {
            context.Response.Headers["X-Identity-Delivery-Setting"] = delivery.SettingHealth;
            IdentityTelemetry.ReadinessChecksCounter.Add(1);
            var result = await bus.InvokeAsync<ErrorOr<ReadinessSnapshot>>(
                new GetReadinessQuery(),
                cancellationToken);

            return result.Match(
                snapshot => Results.Json(
                    new PublicReadinessPayload("ready", snapshot.Component),
                    IdentityJsonContext.Default.PublicReadinessPayload),
                errors => Results.Json(
                    new PublicError(
                        StatusCodes.Status503ServiceUnavailable,
                        errors[0].Code,
                        errors[0].Description,
                        context.TraceIdentifier),
                    IdentityJsonContext.Default.PublicError,
                    statusCode: StatusCodes.Status503ServiceUnavailable));
        });
    }
}
