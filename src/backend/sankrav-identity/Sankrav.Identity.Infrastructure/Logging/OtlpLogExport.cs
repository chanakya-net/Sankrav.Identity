using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Infrastructure.Observability;
using Serilog;
using Serilog.Configuration;
using Serilog.Events;

namespace Sankrav.Identity.Infrastructure.Logging;

/// <summary>
/// Sends logs to whichever OTLP provider the standard OTEL_EXPORTER_OTLP_* settings name, so changing provider needs no code change.
/// </summary>
public static class OtlpLogExport
{
    private const string EndpointKey = "OTEL_EXPORTER_OTLP_ENDPOINT";
    private const string LogsEndpointKey = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT";
    private const string ServiceNameKey = "OTEL_SERVICE_NAME";

    /// <summary>Adds the exporter behind <paramref name="redactor"/>, or nothing when no provider is configured.</summary>
    public static LoggerConfiguration WriteToOtlp(
        this LoggerConfiguration logger,
        IConfiguration configuration,
        IHostEnvironment environment,
        LogEventRedactor redactor,
        int capacity)
    {
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        var options = new IdentityPlatformOptions();
        configuration.GetSection(IdentityPlatformOptions.SectionName).Bind(options);
        var shared = IdentityTelemetry.ParseEndpoint(options.OtlpEndpoint) ?? IdentityTelemetry.EnvironmentEndpoint(EndpointKey);
        var logs = IdentityTelemetry.ParseEndpoint(options.OtlpEndpoint) is null
            ? IdentityTelemetry.EnvironmentEndpoint(LogsEndpointKey)
            : null;
        return shared is null && logs is null
            ? logger
            : IgnoreExporterRequests(logger).WriteTo.Async(
                pipeline => pipeline.Sink(LoggerSinkConfiguration.Wrap(
                    sink => new RedactingSink(sink, redactor),
                    redacted => AddExporter(redacted, shared, logs, environment, options, capacity))),
                bufferSize: capacity,
                blockWhenFull: false);
    }

    // Traces and metrics are sent through named HTTP clients, which would otherwise log four lines for every send.
    private static LoggerConfiguration IgnoreExporterRequests(LoggerConfiguration logger) =>
        logger
            .MinimumLevel.Override("System.Net.Http.HttpClient.OtlpTraceExporter", LogEventLevel.Warning)
            .MinimumLevel.Override("System.Net.Http.HttpClient.OtlpMetricExporter", LogEventLevel.Warning);

    private static void AddExporter(
        LoggerSinkConfiguration sinks,
        Uri? shared,
        Uri? logs,
        IHostEnvironment environment,
        IdentityPlatformOptions options,
        int capacity) =>
        sinks.OpenTelemetry(
            exporter =>
            {
                exporter.Endpoint = shared?.OriginalString;
                exporter.LogsEndpoint = logs?.OriginalString;
                exporter.TracesEndpoint = null;
                exporter.ResourceAttributes = IdentityTelemetry.ResourceAttributes(environment, options)
                    .Append(new KeyValuePair<string, object>("service.name", IdentityTelemetry.ServiceNameFor(options)))
                    .Append(new KeyValuePair<string, object>("service.version", options.ReleaseVersion))
                    .ToDictionary();
                exporter.BatchingOptions.QueueLimit = capacity;
            },
            ReadSetting);

    // The endpoint is resolved above, and the service name must match the one on traces and metrics.
    private static string? ReadSetting(string name) =>
        name is EndpointKey or LogsEndpointKey or ServiceNameKey ? null : Environment.GetEnvironmentVariable(name);
}
