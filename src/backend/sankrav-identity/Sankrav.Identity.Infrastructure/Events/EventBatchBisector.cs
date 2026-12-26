using System.Diagnostics;

namespace Sankrav.Identity.Infrastructure.Events;

internal sealed record BisectInput(
    string Issuer,
    string Product,
    string EndpointUri,
    string Credential,
    EventSigningMaterial SigningKey,
    DateTimeOffset NowUtc);

internal delegate Task<(HashSet<Guid> Acked, string? ErrorCode, bool IsBadRequest)> PostEnvelopeDelegate(
    string endpointUri,
    string signedEnvelope,
    string credential,
    int eventCount,
    CancellationToken cancellationToken);

internal sealed record BisectCallbacks(
    PostEnvelopeDelegate PostEnvelopeAsync,
    Func<IReadOnlyCollection<Guid>, CancellationToken, Task>? OnProgressAsync,
    Func<CancellationToken, Task>? OnUrgentCompletedAsync = null);

internal sealed record BisectConfig(int EnvelopeLifetimeSeconds, int LeaseDurationSeconds, TimeProvider? Clock = null);

internal sealed record BisectState(
    HashSet<Guid> PermanentIds,
    Dictionary<Guid, string> PerRowErrors)
{
    public HashSet<Guid> Acked { get; } = [];
    public List<OutboxEventRow> BadCandidates { get; } = [];
    public Queue<OutboxEventRow[]> Queue { get; } = new();
}

internal static class EventBatchBisector
{
    public static async Task<(HashSet<Guid> Acked, string? LastError)> IsolateBadRequestAsync(
        BisectInput input,
        OutboxEventRow[] rows,
        BisectConfig config,
        BisectCallbacks callbacks,
        BisectState state,
        CancellationToken cancellationToken)
    {
        EnqueueHalves(state.Queue, rows);
        var lastError = await DrainQueueAsync(input, config, callbacks, state, cancellationToken);
        if (ClassifyBadCandidates(state))
        {
            lastError = "http_400_all_failed";
        }

        return (state.Acked, lastError ?? "http_400");
    }

    public static async Task<(HashSet<Guid> Acked, string? LastError)> IsolateMixedPriorityAsync(
        BisectInput input,
        (OutboxEventRow[] Urgent, OutboxEventRow[] Ordinary) groups,
        BisectConfig config,
        BisectCallbacks callbacks,
        BisectState state,
        CancellationToken cancellationToken)
    {
        state.Queue.Enqueue(groups.Urgent);
        var urgentErr = await DrainQueueAsync(input, config, callbacks, state, cancellationToken);
        if (callbacks.OnUrgentCompletedAsync is not null)
        {
            await callbacks.OnUrgentCompletedAsync(cancellationToken);
        }

        state.Queue.Enqueue(groups.Ordinary);
        var ordinaryErr = await DrainQueueAsync(input, config, callbacks, state, cancellationToken);
        var allFailed = ClassifyBadCandidates(state);
        var lastError = allFailed ? "http_400_all_failed" : (ordinaryErr ?? urgentErr ?? "http_400");
        return (state.Acked, lastError);
    }

    private static async Task<string?> DrainQueueAsync(
        BisectInput input,
        BisectConfig config,
        BisectCallbacks callbacks,
        BisectState state,
        CancellationToken cancellationToken)
    {
        var leaseSeconds = Math.Max(10, config.LeaseDurationSeconds);
        var renewEvery = TimeSpan.FromSeconds(Math.Max(2, leaseSeconds / 3.0));
        var lastRenew = Stopwatch.GetTimestamp();
        string? lastError = null;

        while (state.Queue.Count > 0 && !cancellationToken.IsCancellationRequested)
        {
            if (Stopwatch.GetElapsedTime(lastRenew) >= renewEvery && callbacks.OnProgressAsync is not null)
            {
                await callbacks.OnProgressAsync([], cancellationToken);
                lastRenew = Stopwatch.GetTimestamp();
            }

            var slice = state.Queue.Dequeue();
            var (sliceErr, savedProgress) = await ProcessSliceAsync(
                input, slice, config, callbacks, state, cancellationToken);
            if (sliceErr is not null)
            {
                lastError = sliceErr;
            }

            if (savedProgress)
            {
                lastRenew = Stopwatch.GetTimestamp();
            }
        }

        return lastError;
    }

    private static async Task<(string? Error, bool SavedProgress)> ProcessSliceAsync(
        BisectInput input,
        OutboxEventRow[] slice,
        BisectConfig config,
        BisectCallbacks callbacks,
        BisectState state,
        CancellationToken cancellationToken)
    {
        var signed = EventEnvelopeSigner.SignDelivery(
            new DeliverySignRequest(
                input.Issuer, input.Product, slice,
                config.Clock?.GetUtcNow() ?? input.NowUtc, config.EnvelopeLifetimeSeconds),
            input.SigningKey);
        if (signed.IsError)
        {
            AssignSliceError(slice, signed.FirstError.Code, state.PerRowErrors);
            return (signed.FirstError.Code, false);
        }

        var (sliceAck, err, isBad) = await callbacks.PostEnvelopeAsync(
            input.EndpointUri, signed.Value, input.Credential, slice.Length, cancellationToken);
        sliceAck.IntersectWith(slice.Select(row => row.Id));
        if (sliceAck.Count > 0)
        {
            foreach (var id in sliceAck)
            {
                state.Acked.Add(id);
            }

            if (callbacks.OnProgressAsync is not null)
            {
                await callbacks.OnProgressAsync(sliceAck, cancellationToken);
            }

            if (sliceAck.Count < slice.Length)
            {
                AssignUnackedError(slice, sliceAck, err ?? "partial_ack", state.PerRowErrors);
            }

            return (null, callbacks.OnProgressAsync is not null);
        }

        if (!isBad)
        {
            var failure = err ?? "delivery_failed";
            AssignSliceError(slice, failure, state.PerRowErrors);
            return (failure, false);
        }

        if (slice.Length == 1)
        {
            state.BadCandidates.Add(slice[0]);
            state.PerRowErrors[slice[0].Id] = "http_400";
            return (null, false);
        }

        EnqueueHalves(state.Queue, slice);
        return (null, false);
    }

    internal static bool ClassifyBadCandidates(BisectState state)
    {
        if (state.BadCandidates.Count == 0)
        {
            return false;
        }

        var consumerAcceptedOtherEvents = state.Acked.Count > 0;
        for (var i = 0; i < state.BadCandidates.Count; i++)
        {
            var row = state.BadCandidates[i];
            if (!consumerAcceptedOtherEvents)
            {
                state.PerRowErrors[row.Id] = "http_400_all_failed";
                continue;
            }

            state.PermanentIds.Add(row.Id);
            state.PerRowErrors[row.Id] = "http_400";
        }

        return !consumerAcceptedOtherEvents;
    }

    private static void EnqueueHalves(Queue<OutboxEventRow[]> queue, OutboxEventRow[] rows)
    {
        var mid = rows.Length / 2;
        if (mid > 0)
        {
            queue.Enqueue(rows[..mid]);
        }

        if (rows.Length - mid > 0)
        {
            queue.Enqueue(rows[mid..]);
        }
    }

    private static void AssignSliceError(OutboxEventRow[] slice, string err, Dictionary<Guid, string> perRowErrors)
    {
        for (var i = 0; i < slice.Length; i++)
        {
            perRowErrors[slice[i].Id] = err;
        }
    }

    private static void AssignUnackedError(
        OutboxEventRow[] slice,
        HashSet<Guid> acked,
        string err,
        Dictionary<Guid, string> perRowErrors)
    {
        for (var i = 0; i < slice.Length; i++)
        {
            if (!acked.Contains(slice[i].Id))
            {
                perRowErrors[slice[i].Id] = err;
            }
        }
    }
}
