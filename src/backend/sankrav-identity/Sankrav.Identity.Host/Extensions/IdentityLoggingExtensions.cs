using Sankrav.Identity.Infrastructure.Logging;
using Serilog;
using Serilog.Events;
using Serilog.Sinks.SystemConsole.Themes;

namespace Sankrav.Identity.Host.Extensions;

public static class IdentityLoggingExtensions
{
    public static WebApplicationBuilder AddIdentityLogging(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Host.UseSerilog((_, services, loggerConfig) =>
        {
            var redactor = services.GetService<LogEventRedactor>() ?? new LogEventRedactor(maskPersonalData: true);
            loggerConfig
                .MinimumLevel.Information()
                .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)
                .MinimumLevel.Override("Microsoft.EntityFrameworkCore", LogEventLevel.Warning)
                .Enrich.FromLogContext()
                .WriteTo.Async(
                    sink => sink.Sink(new RedactingSink(CreateConsoleSink(), redactor)),
                    bufferSize: 1024,
                    blockWhenFull: false);
        });
        return builder;
    }

    private static Serilog.Core.Logger CreateConsoleSink() =>
        new LoggerConfiguration()
            .WriteTo.Console(
                theme: ConsoleTheme.None,
                formatProvider: System.Globalization.CultureInfo.InvariantCulture)
            .CreateLogger();
}
