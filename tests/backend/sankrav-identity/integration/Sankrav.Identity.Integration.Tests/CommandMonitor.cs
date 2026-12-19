using System.Diagnostics;

namespace Sankrav.Identity.Integration.Tests;

// The account store uses the pooled Npgsql data source directly, outside the EF interceptor.
internal sealed class CommandMonitor : IDisposable
{
    private readonly ActivityListener _listener;
    private int _count;

    public CommandMonitor()
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "Npgsql",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                if (activity.Kind == ActivityKind.Client && activity.GetTagItem("db.query.text") is string)
                {
                    Interlocked.Increment(ref _count);
                }
            },
        };
        ActivitySource.AddActivityListener(_listener);
    }

    internal void Expect(int commands) => Assert.Equal(commands, Interlocked.Exchange(ref _count, 0));

    public void Dispose() => _listener.Dispose();
}
