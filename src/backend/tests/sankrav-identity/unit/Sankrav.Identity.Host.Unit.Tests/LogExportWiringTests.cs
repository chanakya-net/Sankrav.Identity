using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Sankrav.Identity.Host.Extensions;
using Sankrav.Identity.Infrastructure.Unit.Tests;
using Sankrav.Identity.Worker.Extensions;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class LogExportWiringTests
{
    private static readonly Action<ILogger, string, Exception?> WiringProbe =
        LoggerMessage.Define<string>(LogLevel.Warning, new EventId(1, nameof(WiringProbe)), "Wiring probe for {Email}");

    [Theory]
    [InlineData("host")]
    [InlineData("worker")]
    public async Task AppLogs_ReachTheConfiguredProvider(string component)
    {
        await using var collector = await OtlpCollector.StartAsync();
        using var environment = new ExporterEnvironment(new Dictionary<string, string?>
        {
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
        });

        await using (var app = CreateSut(component, collector.Origin))
        {
            WiringProbe(app.Services.GetRequiredService<ILogger<LogExportWiringTests>>(), "person@example.test", null);
        }

        var request = Assert.Single(collector.Requests);
        Assert.Equal("/v1/logs", request.Path);
        Assert.Contains($"Sankrav.Identity.{component}", request.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("person@example.test", request.Body, StringComparison.Ordinal);
    }

    private static WebApplication CreateSut(string component, string endpoint)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Configuration["IdentityPlatform:ComponentName"] = component;
        builder.Configuration["IdentityPlatform:OtlpEndpoint"] = endpoint;
        return (component == "host" ? builder.AddIdentityLogging() : builder.AddWorkerLogging()).Build();
    }
}
