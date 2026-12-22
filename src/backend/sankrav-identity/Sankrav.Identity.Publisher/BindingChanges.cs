namespace Sankrav.Identity.Publisher;

/// <summary>Wakes the servers that wait for new settings, so they need not ask every few seconds.</summary>
internal sealed class BindingChanges
{
    private volatile TaskCompletionSource _next = Create();

    internal Task Next => _next.Task;
    internal bool Closed { get; private set; }

    internal void Signal() => Interlocked.Exchange(ref _next, Create()).TrySetResult();

    /// <summary>Answers everybody at shutdown, so a release does not wait for open requests.</summary>
    internal void Close()
    {
        Closed = true;
        Signal();
    }

    private static TaskCompletionSource Create() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
