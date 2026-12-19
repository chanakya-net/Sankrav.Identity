using System.Collections.Concurrent;
using System.Diagnostics;

namespace Sankrav.Identity.Integration.Tests;

// The account store uses the pooled Npgsql data source directly, outside the EF interceptor.
internal sealed class CommandMonitor : IDisposable
{
    private readonly ActivityListener _listener;
    private readonly ConcurrentQueue<string> _queries = new();
    private int _count;

    public CommandMonitor()
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "Npgsql",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                if (activity.Kind == ActivityKind.Client && activity.GetTagItem("db.query.text") is string sql)
                {
                    _queries.Enqueue(sql);
                    Interlocked.Increment(ref _count);
                }
            },
        };
        ActivitySource.AddActivityListener(_listener);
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

    internal void Expect(int commands) => Assert.Equal(commands, Take());

    public void Dispose() => _listener.Dispose();
}
