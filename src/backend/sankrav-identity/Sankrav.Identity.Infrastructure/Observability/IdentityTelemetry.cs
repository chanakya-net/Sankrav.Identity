using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Sankrav.Identity.Application.Common.Options;

namespace Sankrav.Identity.Infrastructure.Observability;

public static class IdentityTelemetry
{
    public const string ServiceName = "Sankrav.Identity";
    public static readonly ActivitySource ActivitySource = new(ServiceName);
    public static readonly Meter Meter = new(ServiceName, "1.0.0");

    public static readonly Counter<long> ReadinessChecksCounter =
        Meter.CreateCounter<long>("identity.readiness.checks");

    public static readonly Counter<long> DeliverySentCounter =
        Meter.CreateCounter<long>("identity.delivery.sent");

    public static readonly Counter<long> DeliveryFailedCounter =
        Meter.CreateCounter<long>("identity.delivery.failed");

    public static readonly Counter<long> DeploymentMarkersCounter =
        Meter.CreateCounter<long>("identity.deployment.markers");

    public static IServiceCollection AddIdentityOpenTelemetry(
        this IServiceCollection services,
        IHostEnvironment environment,
        IdentityPlatformOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(options);

        var otlpEndpoint = !string.IsNullOrWhiteSpace(options.OtlpEndpoint)
            ? options.OtlpEndpoint
            : Environment.GetEnvironmentVariable("OTEL_EXPORTER_OTLP_ENDPOINT");
        var hasOtlp = Uri.TryCreate(otlpEndpoint, UriKind.Absolute, out var otlpUri);

        services.AddOpenTelemetry()
            .ConfigureResource(resource => resource
                .AddService(
                    serviceName: $"{ServiceName}.{options.ComponentName}",
                    serviceVersion: options.ReleaseVersion)
                .AddAttributes(
                [
                    new KeyValuePair<string, object>("deployment.environment", environment.EnvironmentName),
                    new KeyValuePair<string, object>("identity.component", options.ComponentName),
                    new KeyValuePair<string, object>("identity.release", options.ReleaseVersion),
                ]))
            .WithTracing(tracing =>
            {
                tracing
                    .AddSource(ServiceName)
                    .AddHttpClientInstrumentation();
                if (hasOtlp && otlpUri is not null)
                {
                    tracing.AddOtlpExporter(exporter => exporter.Endpoint = otlpUri);
                }
            })
            .WithMetrics(metrics =>
            {
                metrics
                    .AddMeter(ServiceName)
                    .AddHttpClientInstrumentation();
                if (hasOtlp && otlpUri is not null)
                {
                    metrics.AddOtlpExporter(exporter => exporter.Endpoint = otlpUri);
                }
            });

        return services;
    }
}
