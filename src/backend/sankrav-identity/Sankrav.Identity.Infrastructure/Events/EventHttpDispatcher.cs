using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Events;

public sealed class EventHttpDispatcher(
    IHttpClientFactory httpClients,
    IServiceCredentialProvider serviceCredentials,
    WorkerEventSigningKeyCache signingKeyCache,
    ProductEndpointCache endpointCache,
    IOptions<SessionsEventsOptions> options,
    IOptions<IdentityPlatformOptions> platformOptions,
    TimeProvider clock)
{
    public const string HttpClientName = "ProductEventDelivery";

    private readonly ConcurrentDictionary<string, (string Secret, DateTimeOffset ExpiresAtUtc)> _credentialCache =
        new(StringComparer.Ordinal);

    private sealed record LogoutDispatchContext(
        string Issuer,
        string Product,
        string Credential,
        DateTimeOffset Now,
        EventSigningMaterial SigningKey);

    private sealed record LogoutSendState(
        LogoutDispatchContext Context,
        int LifetimeSeconds,
        SemaphoreSlim Gate,
        ConcurrentBag<Guid> FailedIds,
        ConcurrentBag<(Guid RowId, string ClientId)> SucceededClients);

    private sealed record MixedBatchContext(
        LogoutDispatchContext Dispatch,
        string EventEndpointUri,
        IReadOnlyList<ClientLogoutTarget> LogoutTargets,
        OutboxEventRow[] AllValidRows,
        HashSet<Guid> Acked,
        HashSet<Guid> LogoutsHandledIds,
        HashSet<Guid> AlreadyFinalizedIds,
        DispatchProgressCallbacks? Progress);

    private sealed record BatchPartition(
        OutboxEventRow[] PendingRows,
        bool HasPendingUrgent,
        bool HasPendingOrdinary);

    public void InvalidateSigningKeys() => signingKeyCache.Invalidate();
    public void InvalidateEndpoints() => endpointCache.Invalidate();
    public void ClearCredentialCache() => _credentialCache.Clear();

    public async Task<ProductDispatchResult> DispatchAsync(
        string product,
        OutboxEventRow[] rows,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        DispatchProgressCallbacks? progress = null)
    {
        ArgumentNullException.ThrowIfNull(rows);
        var issuer = platformOptions.Value.IssuerUri?.Trim().TrimEnd('/') ?? string.Empty;
        if (string.IsNullOrWhiteSpace(issuer))
        {
            return ProductDispatchResult.Transient("issuer_unconfigured");
        }

        var keyResult = await signingKeyCache.GetActiveKeyAsync(cancellationToken);
        if (keyResult.IsError)
        {
            return ProductDispatchResult.Transient("signing_key_unavailable");
        }

        using var keyLease = keyResult.Value;
        var endpoints = await endpointCache.GetAsync(product, cancellationToken);
        if (endpoints is null || string.IsNullOrWhiteSpace(endpoints.EventEndpointUri))
        {
            return ProductDispatchResult.Transient("endpoint_unconfigured");
        }

        var secret = await GetDeliveryCredentialAsync(product, now, cancellationToken);
        if (secret is null)
        {
            return ProductDispatchResult.Transient("credential_unavailable");
        }

        var permanentIds = new HashSet<Guid>();
        var perRowErrors = new Dictionary<Guid, string>();
        var validRows = LogoutWorkPlanner.FilterValidPayloadRows(rows, permanentIds, perRowErrors);
        if (validRows.Length == 0)
        {
            return new([], permanentIds, [], [], perRowErrors, "payload_too_large");
        }

        var ctx = new LogoutDispatchContext(issuer, product, secret, now, keyLease.Material);
        var acked = new HashSet<Guid>();
        var part = PartitionValidRows(validRows, acked);
        var logoutsHandledIds = new HashSet<Guid>();
        var alreadyFinalizedIds = new HashSet<Guid>();
        var mixedCtx = new MixedBatchContext(
            ctx, endpoints.EventEndpointUri, endpoints.LogoutTargets, validRows,
            acked, logoutsHandledIds, alreadyFinalizedIds, progress);
        var earlyLogout = LogoutDispatchOutcome.Empty;

        string? errorCode = null;
        if (part.PendingRows.Length > 0)
        {
            var bisectState = new BisectState(permanentIds, perRowErrors);
            var (newlyAcked, postError, mixedLogout) = await SendBatchWithIsolationAsync(
                mixedCtx, part.PendingRows, part.HasPendingUrgent && part.HasPendingOrdinary, bisectState, cancellationToken);
            errorCode = postError;
            earlyLogout = LogoutDispatchOutcome.Merge(earlyLogout, mixedLogout);
            foreach (var id in newlyAcked)
            {
                acked.Add(id);
            }
        }

        var remainingRows = logoutsHandledIds.Count == 0
            ? validRows
            : validRows.Where(r => !logoutsHandledIds.Contains(r.Id)).ToArray();
        var tailLogout = acked.Count > 0 && remainingRows.Length > 0 && endpoints.LogoutTargets.Count > 0
            ? await DispatchLogoutsAsync(ctx, endpoints.LogoutTargets, remainingRows, acked, cancellationToken)
            : LogoutDispatchOutcome.Empty;
        var logoutOutcome = LogoutDispatchOutcome.Merge(earlyLogout, tailLogout);
        return new(
            acked, permanentIds, logoutOutcome.FailedIds, logoutOutcome.PausedIds,
            perRowErrors, errorCode, logoutOutcome.DeliveredClients,
            alreadyFinalizedIds.Count > 0 ? alreadyFinalizedIds : null);
    }

    private static BatchPartition PartitionValidRows(OutboxEventRow[] validRows, HashSet<Guid> acked)
    {
        var pending = new List<OutboxEventRow>(validRows.Length);
        var hasPendingUrgent = false;
        var hasPendingOrdinary = false;
        for (var i = 0; i < validRows.Length; i++)
        {
            var row = validRows[i];
            if (row.EventAlreadyDelivered)
            {
                acked.Add(row.Id);
            }
            else
            {
                pending.Add(row);
                if (row.Priority <= LifecycleEventTypes.RevocationPriority)
                {
                    hasPendingUrgent = true;
                }
                else
                {
                    hasPendingOrdinary = true;
                }
            }
        }

        return new([.. pending], hasPendingUrgent, hasPendingOrdinary);
    }

    private async Task<(HashSet<Guid> Acked, string? ErrorCode, LogoutDispatchOutcome EarlyLogout)> SendBatchWithIsolationAsync(
        MixedBatchContext mixed,
        OutboxEventRow[] pendingRows,
        bool isMixedPriority,
        BisectState state,
        CancellationToken cancellationToken)
    {
        var cfg = options.Value;
        var ctx = mixed.Dispatch;
        var endpointUri = mixed.EventEndpointUri;
        var signed = EventEnvelopeSigner.SignDelivery(
            new DeliverySignRequest(ctx.Issuer, ctx.Product, pendingRows, clock.GetUtcNow(), cfg.EnvelopeLifetimeSeconds),
            ctx.SigningKey);
        if (signed.IsError)
        {
            return ([], signed.FirstError.Code, LogoutDispatchOutcome.Empty);
        }

        var (acked, errorCode, badRequest) = await PostSignedEnvelopeAsync(
            endpointUri, signed.Value, ctx.Credential, pendingRows.Length, cancellationToken);
        if (!badRequest)
        {
            acked.IntersectWith(pendingRows.Select(row => row.Id));
            return (acked, acked.Count == pendingRows.Length ? null : errorCode ?? "partial_ack", LogoutDispatchOutcome.Empty);
        }

        if (pendingRows.Length == 1)
        {
            state.PerRowErrors[pendingRows[0].Id] = "http_400_all_failed";
            return ([], "http_400_all_failed", LogoutDispatchOutcome.Empty);
        }

        var bisectInput = new BisectInput(ctx.Issuer, ctx.Product, endpointUri, ctx.Credential, ctx.SigningKey, ctx.Now);
        var bisectCfg = new BisectConfig(cfg.EnvelopeLifetimeSeconds, cfg.LeaseDurationSeconds, clock);

        if (isMixedPriority)
        {
            var pendingUrgent = pendingRows.Where(r => r.Priority <= LifecycleEventTypes.RevocationPriority).ToArray();
            var pendingOrdinary = pendingRows.Where(r => r.Priority > LifecycleEventTypes.RevocationPriority).ToArray();
            var urgentLogout = LogoutDispatchOutcome.Empty;
            var mixedCallbacks = new BisectCallbacks(
                PostSignedEnvelopeAsync,
                mixed.Progress?.OnLeaseProgressAsync,
                async ct => urgentLogout = await FlushAckedUrgentAsync(mixed, state.Acked, ct));
            var (mixedAck, mixedErr) = await EventBatchBisector.IsolateMixedPriorityAsync(
                bisectInput, (pendingUrgent, pendingOrdinary), bisectCfg, mixedCallbacks, state, cancellationToken);
            return (mixedAck, mixedErr, urgentLogout);
        }

        // New events were already attempted; only an ordinary-only split should flush logout retries beforehand.
        var retryLogout = pendingRows.All(r => r.Priority > LifecycleEventTypes.RevocationPriority)
            ? await FlushAckedUrgentAsync(mixed, state.Acked, cancellationToken)
            : LogoutDispatchOutcome.Empty;
        var callbacks = new BisectCallbacks(PostSignedEnvelopeAsync, mixed.Progress?.OnLeaseProgressAsync);
        var (isolatedAck, isolatedErr) = await EventBatchBisector.IsolateBadRequestAsync(
            bisectInput, pendingRows, bisectCfg, callbacks, state, cancellationToken);
        return (isolatedAck, isolatedErr, retryLogout);
    }

    private async Task<LogoutDispatchOutcome> FlushAckedUrgentAsync(
        MixedBatchContext mixed,
        HashSet<Guid> stateAcked,
        CancellationToken cancellationToken)
    {
        foreach (var id in stateAcked)
        {
            mixed.Acked.Add(id);
        }

        var readyUrgent = mixed.AllValidRows
            .Where(r => r.Priority <= LifecycleEventTypes.RevocationPriority
                && mixed.Acked.Contains(r.Id)
                && !mixed.LogoutsHandledIds.Contains(r.Id))
            .ToArray();
        return readyUrgent.Length > 0
            ? await FinalizeUrgentRowsAsync(mixed, readyUrgent, cancellationToken)
            : LogoutDispatchOutcome.Empty;
    }

    private async Task<LogoutDispatchOutcome> FinalizeUrgentRowsAsync(
        MixedBatchContext mixed,
        OutboxEventRow[] urgentRows,
        CancellationToken cancellationToken)
    {
        var urgentAcked = new HashSet<Guid>(urgentRows.Length);
        for (var i = 0; i < urgentRows.Length; i++)
        {
            urgentAcked.Add(urgentRows[i].Id);
            mixed.LogoutsHandledIds.Add(urgentRows[i].Id);
        }

        var outcome = mixed.LogoutTargets.Count > 0
            ? await DispatchLogoutsAsync(mixed.Dispatch, mixed.LogoutTargets, urgentRows, urgentAcked, cancellationToken)
            : LogoutDispatchOutcome.Empty;
        if (mixed.Progress?.OnUrgentFinalizedAsync is not null)
        {
            var urgentResult = new ProductDispatchResult(
                urgentAcked, [], outcome.FailedIds, outcome.PausedIds, [], null, outcome.DeliveredClients);
            await mixed.Progress.OnUrgentFinalizedAsync(urgentRows, urgentResult, cancellationToken);
            foreach (var id in urgentAcked)
            {
                mixed.AlreadyFinalizedIds.Add(id);
            }
        }

        return outcome;
    }

    private async Task<(HashSet<Guid> Acked, string? ErrorCode, bool IsBadRequest)> PostSignedEnvelopeAsync(
        string endpointUri,
        string compactJws,
        string credential,
        int expectedCount,
        CancellationToken cancellationToken)
    {
        try
        {
            using var client = httpClients.CreateClient(HttpClientName);
            using var request = new HttpRequestMessage(HttpMethod.Post, endpointUri)
            {
                Content = new StringContent(compactJws, Encoding.UTF8, "application/sankrav-events+jwt"),
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.IsSuccessStatusCode)
            {
                var parsed = await ReceiverReceipt.ReadAsync(response.Content, deadline.Token);
                return (parsed, parsed.Count == expectedCount ? null : "partial_ack", false);
            }

            return ([], $"http_{(int)response.StatusCode}", response.StatusCode == HttpStatusCode.BadRequest);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or TimeoutException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ([], "transport_unavailable", false);
        }
    }

    private async Task<LogoutDispatchOutcome> DispatchLogoutsAsync(
        LogoutDispatchContext ctx,
        IReadOnlyList<ClientLogoutTarget> targets,
        OutboxEventRow[] validRows,
        HashSet<Guid> acked,
        CancellationToken cancellationToken)
    {
        var pausedIds = new HashSet<Guid>();
        var workItems = new Dictionary<LogoutWorkKey, (ClientLogoutTarget Target, List<Guid> RowIds)>();

        LogoutWorkPlanner.CollectWork(ctx.Product, targets, validRows, acked, pausedIds, workItems);
        if (workItems.Count == 0)
        {
            return new LogoutDispatchOutcome([], pausedIds, []);
        }

        var (failedIds, succeeded) = await ExecuteLogoutWorkAsync(ctx, workItems, cancellationToken);
        var deliveredClients = LogoutWorkPlanner.MergeDeliveredClients(validRows, succeeded);
        return new LogoutDispatchOutcome(failedIds, pausedIds, deliveredClients);
    }

    private async Task<(HashSet<Guid> FailedIds, ConcurrentBag<(Guid RowId, string ClientId)> Succeeded)> ExecuteLogoutWorkAsync(
        LogoutDispatchContext ctx,
        Dictionary<LogoutWorkKey, (ClientLogoutTarget Target, List<Guid> RowIds)> workItems,
        CancellationToken cancellationToken)
    {
        var cfg = options.Value;
        var lifetime = cfg.LogoutTokenLifetimeSeconds;
        var maxConcurrency = Math.Clamp(cfg.LogoutMaxConcurrency, 1, 32);
        var budget = TimeSpan.FromSeconds(Math.Clamp(cfg.LogoutBudgetSeconds, 5, Math.Max(10, cfg.LeaseDurationSeconds - 5)));

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(budget);
        using var gate = new SemaphoreSlim(maxConcurrency, maxConcurrency);

        var failedIds = new ConcurrentBag<Guid>();
        var succeeded = new ConcurrentBag<(Guid RowId, string ClientId)>();
        var state = new LogoutSendState(ctx, lifetime, gate, failedIds, succeeded);
        var tasks = new List<Task>(workItems.Count);
        foreach (var (workKey, (target, rowIds)) in workItems)
        {
            tasks.Add(SendOneLogoutAsync(state, workKey, target, rowIds, budgetCts.Token));
        }

        await Task.WhenAll(tasks);
        cancellationToken.ThrowIfCancellationRequested();
        return ([.. failedIds], succeeded);
    }

    private async Task SendOneLogoutAsync(
        LogoutSendState state,
        LogoutWorkKey workKey,
        ClientLogoutTarget target,
        List<Guid> rowIds,
        CancellationToken cancellationToken)
    {
        try
        {
            await state.Gate.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            AddAll(state.FailedIds, rowIds);
            return;
        }

        try
        {
            var req = new LogoutTokenSignRequest(
                state.Context.Issuer,
                target.ClientId,
                workKey.IsSessionScope ? workKey.TargetKey : null,
                workKey.IsSessionScope ? null : workKey.TargetKey,
                Guid.NewGuid().ToString("N"),
                clock.GetUtcNow(),
                state.LifetimeSeconds);
            var token = EventEnvelopeSigner.SignLogoutToken(req, state.Context.SigningKey);
            if (token.IsError || !await PostLogoutTokenAsync(state.Context, target, token.Value, cancellationToken))
            {
                AddAll(state.FailedIds, rowIds);
                return;
            }

            for (var i = 0; i < rowIds.Count; i++)
            {
                state.SucceededClients.Add((rowIds[i], target.ClientId));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            AddAll(state.FailedIds, rowIds);
        }
        finally
        {
            state.Gate.Release();
        }
    }

    private static void AddAll(ConcurrentBag<Guid> bag, List<Guid> ids)
    {
        for (var i = 0; i < ids.Count; i++)
        {
            bag.Add(ids[i]);
        }
    }

    private async Task<bool> PostLogoutTokenAsync(
        LogoutDispatchContext ctx,
        ClientLogoutTarget target,
        string logoutJwt,
        CancellationToken cancellationToken)
    {
        try
        {
            using var client = httpClients.CreateClient(HttpClientName);
            using var request = new HttpRequestMessage(HttpMethod.Post, target.BackchannelLogoutUri)
            {
                Content = new FormUrlEncodedContent([new KeyValuePair<string, string>("logout_token", logoutJwt)]),
            };
            request.Options.Set(ReceiverTransport.LogoutClient, target.ClientId);
            request.Headers.Add("X-Sankrav-Client", target.ClientId);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ctx.Credential);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var ok = response.IsSuccessStatusCode;
            RecordLogoutMetric(ctx.Product, target.ClientId, ok ? "ok" : $"http_{(int)response.StatusCode}");
            return ok;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or TimeoutException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RecordLogoutMetric(ctx.Product, target.ClientId, "transport_unavailable");
            return false;
        }
    }

    private static void RecordLogoutMetric(string product, string clientId, string outcome) =>
        IdentityTelemetry.LogoutOutcomeCounter.Add(
            1,
            new KeyValuePair<string, object?>("product", product),
            new KeyValuePair<string, object?>("client_id", clientId),
            new KeyValuePair<string, object?>("outcome", outcome));

    private async Task<string?> GetDeliveryCredentialAsync(
        string product,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (_credentialCache.TryGetValue(product, out var cached) && now < cached.ExpiresAtUtc)
        {
            return cached.Secret;
        }

        var loaded = await serviceCredentials.GetCredentialAsync(ServiceCredentialPurpose.EventDelivery, product, cancellationToken);
        if (loaded.IsError)
        {
            return null;
        }

        _credentialCache[product] = (loaded.Value, now.AddSeconds(60));
        return loaded.Value;
    }
}
