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

    public static readonly Counter<long> EventScanCounter =
        Meter.CreateCounter<long>("identity.events.delivery.scans");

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

    public static readonly Counter<long> UnchangedKeyRegistry =
        Meter.CreateCounter<long>("identity.credentials.registry.unchanged");

    public static readonly Counter<long> CredentialChecks =
        Meter.CreateCounter<long>("identity.credentials.checks");

    public static readonly Histogram<double> CredentialCheckInterval =
        Meter.CreateHistogram<double>("identity.credentials.last_full_check_age", unit: "s");

    public static readonly Histogram<double> RegistrySignalDelay =
        Meter.CreateHistogram<double>("identity.credentials.notification.delay", unit: "ms");

    public static readonly Counter<long> VaultReads =
        Meter.CreateCounter<long>("identity.vault.reads");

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

    public static readonly Counter<long> StatusRequestsCounter =
        Meter.CreateCounter<long>("identity.status.requests");

    public static readonly Histogram<int> StatusBatchSizeHistogram =
        Meter.CreateHistogram<int>("identity.status.batch_size");

    public static readonly Histogram<double> StatusLatencyMs =
        Meter.CreateHistogram<double>("identity.status.duration_ms", unit: "ms");

    public static readonly Counter<long> StatusShedCounter =
        Meter.CreateCounter<long>("identity.status.shed");

    public static readonly Counter<long> StatusInactiveCounter =
        Meter.CreateCounter<long>("identity.status.inactive");

    public static readonly Counter<long> SignalsCounter =
        Meter.CreateCounter<long>("identity.signals.total");

    public static readonly Counter<long> SnapshotPagesCounter =
        Meter.CreateCounter<long>("identity.snapshot.pages");

    public static readonly Histogram<double> EventDeliveryDelayMs =
        Meter.CreateHistogram<double>("identity.events.delivery_delay_ms", unit: "ms");

    public static readonly Counter<long> EventDeliveredCounter =
        Meter.CreateCounter<long>("identity.events.delivered");

    public static readonly Counter<long> EventRetryCounter =
        Meter.CreateCounter<long>("identity.events.retries");

    public static readonly Counter<long> EventQuarantinedCounter =
        Meter.CreateCounter<long>("identity.events.quarantined");

    public static readonly Counter<long> EventLagAlertCounter =
        Meter.CreateCounter<long>("identity.events.lag_alerts");

    public static readonly Counter<long> EventEscalationCounter =
        Meter.CreateCounter<long>("identity.events.escalations");

    public static readonly Counter<long> EventQuarantineAlertCounter =
        Meter.CreateCounter<long>("identity.events.quarantine_alerts");

    public static readonly Counter<long> LogoutOutcomeCounter =
        Meter.CreateCounter<long>("identity.logout.outcomes");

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

        var configured = ParseEndpoint(options.OtlpEndpoint);
        var shared = configured is not null || EnvironmentEndpoint("OTEL_EXPORTER_OTLP_ENDPOINT") is not null;
        var traces = EnvironmentEndpoint("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        var metricsEndpoint = EnvironmentEndpoint("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT");

        services.AddOpenTelemetry()
            .ConfigureResource(resource => resource
                .AddService(
                    serviceName: ServiceNameFor(options),
                    serviceVersion: options.ReleaseVersion)
                .AddAttributes(ResourceAttributes(environment, options)))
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

    internal static string ServiceNameFor(IdentityPlatformOptions options) => $"{ServiceName}.{options.ComponentName}";

    internal static KeyValuePair<string, object>[] ResourceAttributes(IHostEnvironment environment, IdentityPlatformOptions options) =>
    [
        new("deployment.environment", DeploymentName(environment, options)),
        new("identity.component", options.ComponentName),
        new("identity.release", options.ReleaseVersion),
    ];

    internal static Uri? EnvironmentEndpoint(string key) => ParseEndpoint(Environment.GetEnvironmentVariable(key));

    internal static Uri? ParseEndpoint(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var endpoint) ? endpoint : null;

    // Azure Dev runs with production settings, so the ASP.NET Core environment alone would label its telemetry "Production".
    private static string DeploymentName(IHostEnvironment environment, IdentityPlatformOptions options) =>
        string.IsNullOrWhiteSpace(options.DeploymentName) ? environment.EnvironmentName : options.DeploymentName;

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
