using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenTelemetry.Trace;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Observability;
using Serilog;
using Serilog.Core;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

[Collection("Exporter environment")]
public sealed class OtlpLogExportTests
{
    [Theory]
    [InlineData(true, false, false, "/v1/logs")]
    [InlineData(true, true, false, "/custom-logs")]
    [InlineData(false, true, false, "/custom-logs")]
    [InlineData(false, false, true, "/v1/logs")]
    [InlineData(false, true, true, "/v1/logs")]
    public async Task Logs_ReachTheConfiguredProviderWithItsHeaders(bool shared, bool specific, bool appEndpoint, string expectedPath)
    {
        await using var collector = await OtlpCollector.StartAsync();
        using var environment = UseCollector(shared ? collector.Origin : null, specific ? collector.Origin + "/custom-logs" : null);

        await using (var logger = CreateSut(collector, appEndpoint ? collector.Origin : string.Empty))
        {
            logger.Information("Provider probe");
        }

        var request = Assert.Single(collector.Requests);
        Assert.Equal(expectedPath, request.Path);
        Assert.Equal("test-key", request.ApiKey);
        Assert.Contains("Provider probe", request.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Logs_AreRedactedAndCarryTheSameServiceIdentityAsTraces()
    {
        await using var collector = await OtlpCollector.StartAsync();
        using var environment = UseCollector(collector.Origin);

        await using (var logger = CreateSut(collector))
        {
            logger.Error(
                new InvalidOperationException("exception-marker"),
                "Sign-in failed for {Email} with {Password}",
                "person-marker@example.test",
                "password-marker");
        }

        var body = Assert.Single(collector.Requests).Body;
        Assert.DoesNotContain("marker", body, StringComparison.Ordinal);
        Assert.Contains(LogEventRedactor.Masked, body, StringComparison.Ordinal);
        Assert.Contains($"{IdentityTelemetry.ServiceName}.worker", body, StringComparison.Ordinal);
        Assert.Contains("azure-dev", body, StringComparison.Ordinal);
        Assert.DoesNotContain("ignored-service-name", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Logs_StayLocalWhenNoProviderIsConfigured()
    {
        await using var collector = await OtlpCollector.StartAsync();
        using var environment = UseCollector(null);
        var configuration = new LoggerConfiguration();

        var result = configuration.WriteToOtlp(Settings(string.Empty), collector.Environment, new LogEventRedactor(), 64);

        Assert.Same(configuration, result);
        await using (var logger = result.CreateLogger())
        {
            logger.Fatal("Provider probe");
        }

        Assert.Empty(collector.Requests);
    }

    [Fact]
    public async Task SendingLogs_RecordsNoSpanAboutItself()
    {
        await using var collector = await OtlpCollector.StartAsync();
        using var environment = UseCollector(collector.Origin);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddIdentityOpenTelemetry(collector.Environment, new IdentityPlatformOptions());
        await using var provider = services.BuildServiceProvider();
        var traces = provider.GetRequiredService<TracerProvider>();

        await using (var logger = CreateSut(collector))
        {
            logger.Information("Provider probe");
        }

        Assert.True(traces.ForceFlush(5000));
        Assert.Equal(["/v1/logs"], collector.Requests.Select(request => request.Path));
    }

    [Fact]
    public async Task SendingTraces_WritesNoLogLines()
    {
        await using var collector = await OtlpCollector.StartAsync();
        using var environment = UseCollector(collector.Origin);

        await using (var logger = CreateSut(collector))
        {
            var services = new ServiceCollection();
            services.AddLogging(logging => logging.AddSerilog(logger));
            // Host and Worker register HTTP clients, and the exporters then log through them.
            services.AddHttpClient();
            services.AddIdentityOpenTelemetry(collector.Environment, new IdentityPlatformOptions());
            await using var provider = services.BuildServiceProvider();
            var traces = provider.GetRequiredService<TracerProvider>();
            IdentityTelemetry.ActivitySource.StartActivity("Trace probe")?.Dispose();
            Assert.True(traces.ForceFlush(5000));
        }

        Assert.Contains(collector.Requests, request => request.Path == "/v1/traces");
        Assert.DoesNotContain(collector.Requests, request => request.Path == "/v1/logs");
    }

    private static Logger CreateSut(OtlpCollector collector, string appEndpoint = "") =>
        new LoggerConfiguration()
            .WriteToOtlp(Settings(appEndpoint), collector.Environment, new LogEventRedactor(), 64)
            .CreateLogger();

    private static IConfiguration Settings(string appEndpoint) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["IdentityPlatform:ComponentName"] = "worker",
                ["IdentityPlatform:DeploymentName"] = "azure-dev",
                ["IdentityPlatform:OtlpEndpoint"] = appEndpoint,
            })
            .Build();

    private static ExporterEnvironment UseCollector(string? endpoint, string? logsEndpoint = null) =>
        new(new Dictionary<string, string?>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = endpoint,
            ["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"] = logsEndpoint,
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
            ["OTEL_EXPORTER_OTLP_HEADERS"] = "api-key=test-key",
            ["OTEL_SERVICE_NAME"] = "ignored-service-name",
        });
}
