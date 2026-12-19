using System.Diagnostics;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using Microsoft.AspNetCore.Http;
using Sankrav.Identity.Host.Middleware;
using Sankrav.Identity.Infrastructure.Logging;

namespace Sankrav.Identity.Benchmarks;

[MemoryDiagnoser]
public class PlatformHotPathBenchmarks
{
    private readonly LogEventRedactor _redactor = new(maskPersonalData: true);
    private const string CleanMessage = "Readiness probe succeeded for host component";
    private const string SensitiveMessage = "Bearer eyJhbGciOiJSUzI1NiJ9.abcdef1234567890 email=alice@sankrav.test";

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
        var redactor = new LogEventRedactor(maskPersonalData: true);
        const string clean = "Readiness probe succeeded for host component";
        const int iterations = 10_000;

        // Warmup
        for (var i = 0; i < 500; i++)
        {
            _ = redactor.ScrubText(clean);
        }

        var beforeClean = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < iterations; i++)
        {
            _ = redactor.ScrubText(clean);
        }

        sw.Stop();
        var cleanAllocPerOp = (GC.GetAllocatedBytesForCurrentThread() - beforeClean) / iterations;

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

        if (cleanAllocPerOp > MaxCleanRedactionBytesPerOp || headersAllocPerOp > MaxSecurityHeadersBytesPerOp)
        {
            Console.Error.WriteLine("Allocation gate exceeded.");
            return 1;
        }

        return 0;
    }
}
