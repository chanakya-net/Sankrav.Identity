using Serilog;
using Serilog.Sinks.Async;
using Serilog.Core;
using Serilog.Events;

namespace Sankrav.Identity.Infrastructure.Logging;

public sealed class RedactingSink(ILogEventSink inner, LogEventRedactor redactor) : ILogEventSink, IDisposable
{
    private readonly ILogEventSink _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    private readonly LogEventRedactor _redactor = redactor ?? throw new ArgumentNullException(nameof(redactor));

    public void Emit(LogEvent logEvent)
    {
        ArgumentNullException.ThrowIfNull(logEvent);
        _inner.Emit(_redactor.Redact(logEvent));
    }

    public void Dispose()
    {
        if (_inner is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }
}

public static class IdentityLogPipeline
{
    public static LoggerConfiguration WriteBounded(
        this LoggerConfiguration configuration,
        ILogEventSink sink,
        LogEventRedactor redactor,
        int capacity,
        IAsyncLogEventSinkMonitor? monitor = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return configuration.WriteTo.Async(
            pipeline => pipeline.Sink(new RedactingSink(sink, redactor)),
            bufferSize: capacity,
            blockWhenFull: false,
            monitor: monitor);
    }
}
