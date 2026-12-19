using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenTelemetry;
using OpenTelemetry.Exporter;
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

    public static readonly Counter<long> OidcAuthorizeCounter =
        Meter.CreateCounter<long>("identity.oidc.authorize");

    public static readonly Counter<long> OidcTokenRedemptionCounter =
        Meter.CreateCounter<long>("identity.oidc.token.redemptions");

    public static readonly Counter<long> OidcCodeReplayCounter =
        Meter.CreateCounter<long>("identity.oidc.code.replays");

    public static readonly Counter<long> OidcDisabledClientCounter =
        Meter.CreateCounter<long>("identity.oidc.client.disabled_hits");

    public static readonly Counter<long> OidcJwksRequestCounter =
        Meter.CreateCounter<long>("identity.oidc.jwks.requests");

    public static readonly Counter<long> OidcKeyMissCounter =
        Meter.CreateCounter<long>("identity.oidc.keys.misses");

    public static readonly Histogram<double> OidcRedemptionLatencyMs =
        Meter.CreateHistogram<double>("identity.oidc.token.redemption.duration_ms", unit: "ms");

    public static readonly Counter<long> PortalScreenCounter =
        Meter.CreateCounter<long>("identity.portal.screens");

    public static readonly Counter<long> PortalContinueChoiceCounter =
        Meter.CreateCounter<long>("identity.portal.continue_choice");

    public static readonly Counter<long> PortalStepUpCounter =
        Meter.CreateCounter<long>("identity.portal.step_up");

    public static readonly Counter<long> PortalMfaCounter =
        Meter.CreateCounter<long>("identity.portal.mfa");

    public static void ConfigureTraceQueue(OtlpExporterOptions exporter)
    {
        ArgumentNullException.ThrowIfNull(exporter);
        exporter.ExportProcessorType = ExportProcessorType.Batch;
        exporter.BatchExportProcessorOptions.MaxQueueSize = 512;
        exporter.BatchExportProcessorOptions.MaxExportBatchSize = 64;
        exporter.BatchExportProcessorOptions.ScheduledDelayMilliseconds = 1000;
    }

    public static IServiceCollection AddIdentityOpenTelemetry(
        this IServiceCollection services,
        IHostEnvironment environment,
        IdentityPlatformOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(options);

        Uri.TryCreate(options.OtlpEndpoint, UriKind.Absolute, out var configured);
        var shared = configured is not null || EnvironmentEndpoint("OTEL_EXPORTER_OTLP_ENDPOINT") is not null;
        var traces = EnvironmentEndpoint("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        var metricsEndpoint = EnvironmentEndpoint("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT");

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
                    .AddHttpClientInstrumentation(settings => settings.RecordException = false)
                    .AddProcessor(new TraceRedactor());
                if (shared || traces is not null)
                {
                    tracing.AddOtlpExporter(exporter =>
                    {
                        ConfigureEndpoint(exporter, configured, traces, "traces");

                        ConfigureTraceQueue(exporter);
                    });
                }
            })
            .WithMetrics(metrics =>
            {
                metrics
                    .AddMeter(ServiceName)
                    .AddHttpClientInstrumentation();
                if (shared || metricsEndpoint is not null)
                {
                    metrics.AddOtlpExporter(exporter =>
                    {
                        ConfigureEndpoint(exporter, configured, metricsEndpoint, "metrics");
                    });
                }
            });

        return services;
    }

    private static Uri? EnvironmentEndpoint(string key) =>
        Uri.TryCreate(Environment.GetEnvironmentVariable(key), UriKind.Absolute, out var endpoint) ? endpoint : null;

    private static void ConfigureEndpoint(OtlpExporterOptions exporter, Uri? configured, Uri? specific, string signal)
    {
        // AddOtlpExporter handles the shared environment endpoint, but ignores signal-specific overrides.
        if (configured is not null)
        {
            exporter.Endpoint = exporter.Protocol == OtlpExportProtocol.HttpProtobuf
                ? new UriBuilder(configured) { Path = configured.AbsolutePath.TrimEnd('/') + "/v1/" + signal }.Uri
                : configured;
        }
        else if (specific is not null)
        {
            exporter.Endpoint = specific;
        }
    }
}

public sealed class TraceRedactor : BaseProcessor<Activity>
{
    public override void OnEnd(Activity data)
    {
        ArgumentNullException.ThrowIfNull(data);
        // Events and links are immutable. Exclude those spans from the batch exporter entirely.
        if (data.Events.Any() || data.Links.Any())
        {
            data.ActivityTraceFlags &= ~ActivityTraceFlags.Recorded;
            return;
        }

        data.DisplayName = data.Kind switch
        {
            ActivityKind.Server => "request",
            ActivityKind.Client => "dependency",
            _ => "operation",
        };
        data.TraceStateString = null;
        data.SetStatus(data.Status);
        foreach (var pair in data.TagObjects.ToArray())
        {
            data.SetTag(pair.Key, null);
        }

        foreach (var pair in data.Baggage.ToArray())
        {
            data.SetBaggage(pair.Key, null);
        }
    }
}
