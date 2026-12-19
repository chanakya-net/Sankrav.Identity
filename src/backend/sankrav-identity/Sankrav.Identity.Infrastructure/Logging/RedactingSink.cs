using System.Threading.Channels;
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

public sealed class BoundedDropLogBuffer : ILogEventSink
{
    private readonly Channel<LogEvent> _channel;
    private readonly LogEventRedactor _redactor;
    private long _droppedCount;
    private long _acceptedCount;

    public BoundedDropLogBuffer(int capacity, LogEventRedactor redactor)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _redactor = redactor ?? throw new ArgumentNullException(nameof(redactor));
        Capacity = capacity;
        _channel = Channel.CreateBounded<LogEvent>(new BoundedChannelOptions(capacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = false,
            SingleWriter = false,
        });
    }

    public int Capacity { get; }
    public long DroppedCount => Interlocked.Read(ref _droppedCount);
    public long AcceptedCount => Interlocked.Read(ref _acceptedCount);

    public void Emit(LogEvent logEvent)
    {
        ArgumentNullException.ThrowIfNull(logEvent);
        var redacted = _redactor.Redact(logEvent);
        if (_channel.Writer.TryWrite(redacted))
        {
            Interlocked.Increment(ref _acceptedCount);
        }
        else
        {
            Interlocked.Increment(ref _droppedCount);
        }
    }

    public IReadOnlyList<LogEvent> Drain()
    {
        var items = new List<LogEvent>();
        while (_channel.Reader.TryRead(out var item))
        {
            items.Add(item);
        }

        return items;
    }
}
