using Sankrav.Identity.Infrastructure.Middleware;
using System.Diagnostics;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using Microsoft.AspNetCore.Http;
using Serilog.Events;
using Serilog.Parsing;
using Sankrav.Identity.Infrastructure.Logging;

namespace Sankrav.Identity.Benchmarks;

[MemoryDiagnoser]
public class PlatformHotPathBenchmarks
{
    private readonly LogEventRedactor _redactor = new(maskPersonalData: true);
    private const string CleanMessage = "Readiness probe succeeded for host component";
    private const string SensitiveMessage = "Bearer eyJhbGciOiJSUzI1NiJ9.abcdef1234567890 email=alice@sankrav.test";

    private readonly LogEvent _event = new(
        DateTimeOffset.UtcNow,
        LogEventLevel.Information,
        null,
        new MessageTemplateParser().Parse("Ready {Component} {Status}"),
        [new LogEventProperty("Component", new ScalarValue("host")), new LogEventProperty("Status", new ScalarValue(200))]);

    private readonly LogEvent _sensitiveEvent = new(
        DateTimeOffset.UtcNow,
        LogEventLevel.Warning,
        null,
        new MessageTemplateParser().Parse("Request {Email} {Authorization} {Description}"),
        [
            new LogEventProperty("Email", new ScalarValue("alice@sankrav.test")),
            new LogEventProperty("Authorization", new ScalarValue("Bearer fixture")),
            new LogEventProperty("Description", new ScalarValue(SensitiveMessage)),
        ]);

    [Benchmark]
    public LogEvent RedactSensitiveEvent() => _redactor.Redact(_sensitiveEvent);

    [Benchmark]
    public LogEvent RedactStructuredEvent() => _redactor.Redact(_event);

    [Benchmark]
    public string RedactCleanText() => _redactor.ScrubText(CleanMessage);

    [Benchmark]
    public string RedactSensitiveText() => _redactor.ScrubText(SensitiveMessage);

    [Benchmark]
    public static void ApplySecurityHeaders()
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/health/ready";
        SecurityHeadersMiddleware.ApplyHeaders(context);
    }
}

public static class Program
{
    public const long MaxCleanRedactionBytesPerOp = 0;
    public const long MaxStructuredEventBytesPerOp = 1024;
    public const long MaxSensitiveEventBytesPerOp = 2048;
    public const long MaxSecurityHeadersBytesPerOp = 1024;

    public static int Main(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Contains("--bm", StringComparer.OrdinalIgnoreCase))
        {
            BenchmarkRunner.Run<PlatformHotPathBenchmarks>();
            return 0;
        }

        return RunAllocationGate();
    }

    private static int RunAllocationGate()
    {
        var benchmarks = new PlatformHotPathBenchmarks();
        const int iterations = 10_000;

        // Warmup
        for (var i = 0; i < 500; i++)
        {
            _ = benchmarks.RedactSensitiveEvent();
            _ = benchmarks.RedactStructuredEvent();
            _ = benchmarks.RedactCleanText();
        }

        var beforeClean = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < iterations; i++)
        {
            _ = benchmarks.RedactCleanText();
        }

        sw.Stop();
        var cleanAllocPerOp = (GC.GetAllocatedBytesForCurrentThread() - beforeClean) / iterations;

        var beforeEvent = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < iterations; i++)
        {
            _ = benchmarks.RedactStructuredEvent();
        }

        var eventBytes = (GC.GetAllocatedBytesForCurrentThread() - beforeEvent) / iterations;
        Console.WriteLine($"Structured Redact(LogEvent): {eventBytes} B/op (limit {MaxStructuredEventBytesPerOp} B/op)");
        var beforeSensitive = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < iterations; i++)
        {
            _ = benchmarks.RedactSensitiveEvent();
        }

        var sensitiveBytes = (GC.GetAllocatedBytesForCurrentThread() - beforeSensitive) / iterations;
        Console.WriteLine($"Sensitive Redact(LogEvent): {sensitiveBytes} B/op (limit {MaxSensitiveEventBytesPerOp} B/op)");
        var headerContext = new DefaultHttpContext();
        headerContext.Request.Path = "/health/ready";
        for (var i = 0; i < 500; i++)
        {
            headerContext.Response.Headers.Clear();
            SecurityHeadersMiddleware.ApplyHeaders(headerContext);
        }

        var beforeHeaders = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < iterations; i++)
        {
            headerContext.Response.Headers.Clear();
            SecurityHeadersMiddleware.ApplyHeaders(headerContext);
        }

        var headersAllocPerOp = (GC.GetAllocatedBytesForCurrentThread() - beforeHeaders) / iterations;

        var usPerOp = sw.Elapsed.TotalMicroseconds / iterations;
        Console.WriteLine(
            $"CleanRedaction: {cleanAllocPerOp} B/op ({usPerOp:F2} us/op, limit {MaxCleanRedactionBytesPerOp} B/op)");
        Console.WriteLine(
            $"SecurityHeaders: {headersAllocPerOp} B/op (limit {MaxSecurityHeadersBytesPerOp} B/op)");

        if (eventBytes > MaxStructuredEventBytesPerOp
            || sensitiveBytes > MaxSensitiveEventBytesPerOp
            || cleanAllocPerOp > MaxCleanRedactionBytesPerOp
            || headersAllocPerOp > MaxSecurityHeadersBytesPerOp)
        {
            Console.Error.WriteLine("Allocation gate exceeded.");
            return 1;
        }

        return 0;
    }
}
