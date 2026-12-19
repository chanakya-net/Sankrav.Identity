using Sankrav.Identity.Infrastructure.Logging;
using Serilog;
using Serilog.Events;
using Serilog.Sinks.SystemConsole.Themes;

namespace Sankrav.Identity.Worker.Extensions;

public static class WorkerLoggingExtensions
{
    public static WebApplicationBuilder AddWorkerLogging(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Host.UseSerilog((_, services, loggerConfig) =>
        {
            var redactor = services.GetService<LogEventRedactor>() ?? new LogEventRedactor(maskPersonalData: true);
            var consoleSink = new LoggerConfiguration()
                .WriteTo.Console(
                    theme: ConsoleTheme.None,
                    formatProvider: System.Globalization.CultureInfo.InvariantCulture)
                .CreateLogger();

            loggerConfig
                .MinimumLevel.Information()
                .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)
                .MinimumLevel.Override("Microsoft.EntityFrameworkCore", LogEventLevel.Warning)
                .WriteTo.Async(
                    sink => sink.Sink(new RedactingSink(consoleSink, redactor)),
                    bufferSize: 512,
                    blockWhenFull: false);
        });

        return builder;
    }
}
