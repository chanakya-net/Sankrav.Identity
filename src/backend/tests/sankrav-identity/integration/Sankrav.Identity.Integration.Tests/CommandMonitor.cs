using System.Collections.Concurrent;
using System.Diagnostics;

namespace Sankrav.Identity.Integration.Tests;

// The account store uses the pooled Npgsql data source directly, outside the EF interceptor.
// Scope counting to commands on the test's async flow or inside an ASP.NET Core HTTP request so
// asynchronous background hosted services (e.g. LISTEN catch-up or session sweepers) cannot race it.
internal sealed class CommandMonitor : IDisposable
{
    private const string MonitorSourceName = "Sankrav.Identity.Tests.CommandMonitor";
    private const string AspNetCoreSourceName = "Microsoft.AspNetCore";
    private const string HttpRequestOperationName = "Microsoft.AspNetCore.Hosting.HttpRequestIn";
    private static readonly ActivitySource Source = new(MonitorSourceName);

    private readonly ActivityListener _listener;
    private readonly Activity? _root;
    private readonly ActivityTraceId _traceId;
    private readonly ConcurrentQueue<string> _queries = new();
    private int _count;

    public CommandMonitor()
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name is "Npgsql" or MonitorSourceName or AspNetCoreSourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                if (activity.Source.Name == "Npgsql"
                    && activity.Kind == ActivityKind.Client
                    && activity.GetTagItem("db.query.text") is string sql
                    && IsInScope(activity))
                {
                    _queries.Enqueue(sql);
                    Interlocked.Increment(ref _count);
                }
            },
        };
        ActivitySource.AddActivityListener(_listener);
        _root = Source.StartActivity("CommandMonitor", ActivityKind.Internal, parentContext: default);
        _traceId = _root?.TraceId ?? default;
    }

    private bool IsInScope(Activity activity)
    {
        if (_traceId != default && activity.TraceId == _traceId)
        {
            return true;
        }

        for (var current = activity.Parent; current is not null; current = current.Parent)
        {
            if (current.Source.Name == AspNetCoreSourceName
                || string.Equals(current.OperationName, HttpRequestOperationName, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    internal int Take()
    {
        while (_queries.TryDequeue(out _))
        {
        }

        return Interlocked.Exchange(ref _count, 0);
    }

    internal string[] TakeWithSql()
    {
        var list = new List<string>();
        while (_queries.TryDequeue(out var sql))
        {
            list.Add(sql);
        }

        _ = Interlocked.Exchange(ref _count, 0);
        return [.. list];
    }

    internal void Expect(int commands)
    {
        var actual = TakeWithSql();
        Assert.True(
            actual.Length == commands,
            $"Expected {commands} SQL command(s), but observed {actual.Length}:\n{string.Join("\n---\n", actual)}");
    }

    public void Dispose()
    {
        _root?.Dispose();
        _listener.Dispose();
    }
}
