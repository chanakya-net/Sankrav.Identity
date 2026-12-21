using System.Diagnostics;
using OpenTelemetry;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Observability;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Sinks.Async;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

[Collection("Exporter environment")]
public sealed class TelemetryPipelineTests
{
    [Fact]
    public void TraceExport_StripsUntrustedFieldsAndDropsImmutableEvents()
    {
        using var exporter = new TraceSink();
        using var queue = CreateTraceQueue(exporter);
        using var filter = new TraceRedactor();
        using var activity = NewSpan();
        activity.SetTag("url.full", "https://example.test/reset?token=marker");
        activity.AddBaggage("email", "marker@example.test");
        activity.TraceStateString = "vendor=marker";
        activity.SetStatus(ActivityStatusCode.Error, "marker");
        filter.OnEnd(activity);
        queue.OnEnd(activity);
        using var exception = NewSpan();
        exception.AddEvent(new ActivityEvent("marker"));
        filter.OnEnd(exception);
        queue.OnEnd(exception);
        Assert.True(queue.ForceFlush(5000));
        Assert.Equal(1, exporter.Exported);
        Assert.Equal("operation", activity.DisplayName);
        Assert.Empty(activity.TagObjects);
        Assert.Null(activity.GetBaggageItem("email"));
        Assert.Null(activity.TraceStateString);
        Assert.Null(activity.StatusDescription);
    }

    [Fact]
    public void BlockedExporters_DropExcessLogsAndSpansWithBoundedRetention()
    {
        using var gate = new ManualResetEventSlim();
        var sink = new LogSink(gate);
        using var logger = new LoggerConfiguration().WriteBounded(sink, new LogEventRedactor(), 512, sink).CreateLogger();
        using var exporter = new TraceSink(gate);
        using var queue = CreateTraceQueue(exporter);
        try
        {
            Flood(2000);
            var before = GC.GetTotalMemory(true);
            Flood(20000);
            var retained = GC.GetTotalMemory(true) - before;
            Assert.InRange(retained, long.MinValue, 8 * 1024 * 1024);
            Assert.InRange(sink.Inspector!.Count, 1, 512);
            Assert.True(sink.Inspector.DroppedMessagesCount > 19000);
        }
        finally
        {
            gate.Set();
        }

        Assert.True(queue.ForceFlush(5000));
        Assert.InRange(exporter.Exported, 1, 512 + 64);

        void Flood(int count)
        {
            for (var n = 0; n < count; n++)
            {
                logger.Information("Bounded event {Index}", n);
                using var span = NewSpan();
                queue.OnEnd(span);
            }
        }
    }

    private static BatchActivityExportProcessor CreateTraceQueue(TraceSink exporter)
    {
        var options = new OpenTelemetry.Exporter.OtlpExporterOptions();
        IdentityTelemetry.ConfigureTraceQueue(options);
        Assert.Equal(ExportProcessorType.Batch, options.ExportProcessorType);
        var queue = options.BatchExportProcessorOptions;
        return new BatchActivityExportProcessor(
            exporter, queue.MaxQueueSize, queue.ScheduledDelayMilliseconds, queue.ExporterTimeoutMilliseconds, queue.MaxExportBatchSize);
    }

    private static Activity NewSpan()
    {
        var span = new Activity("marker") { ActivityTraceFlags = ActivityTraceFlags.Recorded };
        span.Start();
        span.Stop();
        return span;
    }

    private sealed class LogSink(ManualResetEventSlim gate) : ILogEventSink, IAsyncLogEventSinkMonitor
    {
        public IAsyncLogEventSinkInspector? Inspector { get; private set; }
        public void StartMonitoring(IAsyncLogEventSinkInspector inspector) => Inspector = inspector;
        public void StopMonitoring(IAsyncLogEventSinkInspector inspector) => Inspector = null;
        public void Emit(LogEvent logEvent) => gate.Wait(TimeSpan.FromSeconds(20));
    }

    private sealed class TraceSink(ManualResetEventSlim? gate = null) : BaseExporter<Activity>
    {
        public int Exported { get; private set; }

        public override ExportResult Export(in Batch<Activity> batch)
        {
            gate?.Wait(TimeSpan.FromSeconds(20));
            foreach (var _ in batch)
            {
                Exported++;
            }

            return ExportResult.Success;
        }
    }
}
