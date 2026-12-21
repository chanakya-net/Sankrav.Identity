using System.Collections.Concurrent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

[CollectionDefinition("Exporter environment", DisableParallelization = true)]
public sealed class ExporterEnvironmentGroup;

[Collection("Exporter environment")]
public sealed class TelemetryEndpointTests
{
    [Theory]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    public async Task HttpProtobuf_UsesExpectedSignalRoutes(bool shared, bool specific, bool appEndpoint)
    {
        var paths = new ConcurrentBag<string>();
        await using var collector = CreateCollector(paths);
        await collector.StartAsync();
        var origin = collector.Urls.Single();
        var settings = new Dictionary<string, string?>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = shared ? origin : null,
            ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"] = specific ? origin + "/custom-traces" : null,
            ["OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"] = specific ? origin + "/custom-metrics" : null,
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
            ["OTEL_EXPORTER_OTLP_HEADERS"] = null,
        };
        var saved = settings.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var (key, value) in settings)
            {
                Environment.SetEnvironmentVariable(key, value);
            }

            var services = new ServiceCollection();
            services.AddLogging();
            var options = new IdentityPlatformOptions { OtlpEndpoint = appEndpoint ? origin : string.Empty };
            services.AddIdentityOpenTelemetry(collector.Environment, options);
            await using var provider = services.BuildServiceProvider();
            var traces = provider.GetRequiredService<TracerProvider>();
            var metrics = provider.GetRequiredService<MeterProvider>();
            IdentityTelemetry.ActivitySource.StartActivity("probe")?.Dispose();
            IdentityTelemetry.ReadinessChecksCounter.Add(1);
            Assert.True(traces.ForceFlush(5000));
            Assert.True(metrics.ForceFlush(5000));
            Assert.Contains(specific ? "/custom-traces" : "/v1/traces", paths);
            Assert.Contains(specific ? "/custom-metrics" : "/v1/metrics", paths);
        }
        finally
        {
            foreach (var (key, value) in saved)
            {
                Environment.SetEnvironmentVariable(key, value);
            }
        }
    }

    private static WebApplication CreateCollector(ConcurrentBag<string> paths)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var collector = builder.Build();
        collector.Run(async (HttpContext context) =>
        {
            await context.Request.Body.CopyToAsync(Stream.Null, context.RequestAborted);
            paths.Add(context.Request.Path.Value!);
        });
        return collector;
    }
}
