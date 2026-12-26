using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class EventBatchBisectorTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 20, 4, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task CumulativeReceiptCannotAcknowledgeAnUnsuccessfulSiblingSlice()
    {
        using var material = CreateSigningMaterial();
        var rows = Enumerable.Range(1, 4).Select(i => CreateRow(i, LifecycleEventTypes.ProfileChanged, 10)).ToArray();
        var call = 0;
        var (acked, _) = await EventBatchBisector.IsolateBadRequestAsync(
            CreateInput(material),
            rows,
            new BisectConfig(300, 10),
            new BisectCallbacks((_, _, _, _, _) =>
                Task.FromResult<(HashSet<Guid>, string?, bool)>(++call == 1
                    ? ([rows[0].Id, rows[2].Id, Guid.NewGuid()], null, false)
                    : ([], "http_503", false)), null),
            new BisectState([], []),
            CancellationToken.None);
        Assert.Equal(rows[0].Id, Assert.Single(acked));
    }

    [Fact]
    public async Task EndpointWide400_RetainsAllEventsWithoutQuarantine()
    {
        using var material = CreateSigningMaterial();
        var rows = new[]
        {
            CreateRow(1, LifecycleEventTypes.SessionRevoked, LifecycleEventTypes.RevocationPriority),
            CreateRow(2, LifecycleEventTypes.AccountEnabled, 10),
            CreateRow(3, LifecycleEventTypes.SessionRevoked, LifecycleEventTypes.RevocationPriority),
            CreateRow(4, LifecycleEventTypes.ProfileChanged, 10),
        };
        var state = new BisectState([], []);

        var (acked, lastError) = await EventBatchBisector.IsolateBadRequestAsync(
            CreateInput(material),
            rows,
            new BisectConfig(300, 10),
            new BisectCallbacks(
                (_, _, _, _, _) => Task.FromResult<(HashSet<Guid>, string?, bool)>(([], "http_400", true)),
                null),
            state,
            CancellationToken.None);

        Assert.Empty(acked);
        Assert.Equal("http_400_all_failed", lastError);
        Assert.Empty(state.PermanentIds);
        foreach (var row in rows)
        {
            Assert.Equal("http_400_all_failed", state.PerRowErrors[row.Id]);
        }
    }

    [Theory]
    [InlineData(LifecycleEventTypes.ProfileChanged, 10)]
    [InlineData(LifecycleEventTypes.SessionRevoked, 1)]
    public async Task TwoBadEventsAtPositions1And11_DeliversAll18HealthyEventsAndQuarantinesOnlyTheTwoBad(
        string eventType,
        short priority)
    {
        using var material = CreateSigningMaterial();
        var rows = Enumerable.Range(1, 20)
            .Select(i => CreateRow(i, eventType, priority))
            .ToArray();
        // Positions 1 and 11 (indices 0 and 10) sit at the head of each half!
        var badIds = new HashSet<Guid> { rows[0].Id, rows[10].Id };
        var progressCalls = new List<int>();
        var state = new BisectState([], []);

        var (acked, _) = await EventBatchBisector.IsolateBadRequestAsync(
            CreateInput(material),
            rows,
            new BisectConfig(300, 10),
            new BisectCallbacks(
                (_, jws, _, _, _) => Task.FromResult(SimulateReceiver(jws, badIds)),
                (ids, _) =>
                {
                    progressCalls.Add(ids.Count);
                    return Task.CompletedTask;
                }),
            state,
            CancellationToken.None);

        Assert.Equal(18, acked.Count);
        Assert.Equal(badIds, state.PermanentIds);
        Assert.NotEmpty(progressCalls);
    }

    [Fact]
    public async Task BisectTransientAndPartialAck_PreserveRetrySemantics()
    {
        using var material = CreateSigningMaterial();
        var rows = Enumerable.Range(1, 4)
            .Select(i => CreateRow(i, LifecycleEventTypes.ProfileChanged, 10))
            .ToArray();

        // First half returns partial ack; second half returns transient 503.
        var mixedState = new BisectState([], []);
        var call = 0;
        var (mixedAck, lastErr) = await EventBatchBisector.IsolateBadRequestAsync(
            CreateInput(material),
            rows,
            new BisectConfig(300, 10),
            new BisectCallbacks(
                (_, jws, _, _, _) =>
                {
                    call++;
                    var ids = DecodeEventIds(jws);
                    if (call == 1)
                    {
                        return Task.FromResult<(HashSet<Guid>, string?, bool)>(([ids[0]], "partial_ack", false));
                    }

                    return Task.FromResult<(HashSet<Guid>, string?, bool)>(([], "http_503", false));
                },
                (_, _) => Task.CompletedTask),
            mixedState,
            CancellationToken.None);

        Assert.Single(mixedAck);
        Assert.Equal("partial_ack", mixedState.PerRowErrors[rows[1].Id]);
        Assert.Equal("http_503", mixedState.PerRowErrors[rows[2].Id]);
        Assert.Equal("http_503", lastErr);
    }

    [Fact]
    public void EventSigningMaterial_ReferenceCounting_KeepsRsaAliveUntilLastLeaseDisposes()
    {
        var material = CreateSigningMaterial();
        var lease1 = material.TryAcquireLease();
        var lease2Result = material.TryAcquireLeaseResult();
        Assert.NotNull(lease1);
        Assert.True(lease2Result.HasValue && !lease2Result.Value.IsError);
        using var lease2 = lease2Result.Value.Value;

        // Owner disposes while two leases are active -> RSA must remain usable!
        material.Dispose();
        var signed1 = EventEnvelopeSigner.SignLogoutToken(
            new LogoutTokenSignRequest("https://accounts.sankrav.test", "retail-web", "sid-1", null, "jti-1", Now, 300),
            lease1.Material);
        Assert.False(signed1.IsError);
        lease1.Dispose();

        // Still one lease active -> RSA still usable!
        var signed2 = EventEnvelopeSigner.SignLogoutToken(
            new LogoutTokenSignRequest("https://accounts.sankrav.test", "retail-web", "sid-2", null, "jti-2", Now, 300),
            lease2.Material);
        Assert.False(signed2.IsError);
        lease2.Dispose();

        // After final release, new leases cannot be acquired.
        Assert.Null(material.TryAcquireLease());
        Assert.Null(material.TryAcquireLeaseResult());
    }

    [Fact]
    public async Task BisectSigningFailure_RecordsPerRowErrorWithoutThrowing()
    {
        using var material = CreateSigningMaterial();
        var oversized = new string('x', Profile.PayloadBytes + 64);
        var rows = new[]
        {
            new OutboxEventRow(Guid.NewGuid(), "retail", 1, Guid.NewGuid(), LifecycleEventTypes.ProfileChanged,
                Now, 1, oversized, 10, null, null, null, 0),
            CreateRow(2, LifecycleEventTypes.ProfileChanged, 10),
        };
        var state = new BisectState([], []);

        var (acked, lastErr) = await EventBatchBisector.IsolateBadRequestAsync(
            CreateInput(material),
            rows,
            new BisectConfig(300, 10),
            new BisectCallbacks((_, jws, _, _, _) => Task.FromResult(SimulateReceiver(jws, [])), null),
            state,
            CancellationToken.None);

        Assert.Single(acked);
        Assert.NotNull(lastErr);
        Assert.True(state.PerRowErrors.ContainsKey(rows[0].Id));
    }

    private static EventSigningMaterial CreateSigningMaterial()
    {
        var rsa = RSA.Create(2048);
        try
        {
            var material = new EventSigningMaterial("ekid-unit-1", rsa);
            rsa = null;
            return material;
        }
        finally
        {
            rsa?.Dispose();
        }
    }

    private static BisectInput CreateInput(EventSigningMaterial material) =>
        new("https://accounts.sankrav.test", "retail", "https://retail.test/events", "secret", material, Now);

    private static OutboxEventRow CreateRow(long pos, string type, short priority) =>
        new(Guid.NewGuid(), "retail", pos, Guid.NewGuid(), type, Now, 1, "{\"v\":1}", priority, null, null, null, 0);

    private static (HashSet<Guid> Acked, string? Error, bool IsBad) SimulateReceiver(string jws, HashSet<Guid> badIds)
    {
        var ids = DecodeEventIds(jws);
        if (ids.Any(badIds.Contains))
        {
            return ([], "http_400", true);
        }

        return ([.. ids], null, false);
    }

    private static List<Guid> DecodeEventIds(string jws)
    {
        var payloadPart = jws.Split('.')[1];
        var bytes = Base64UrlEncoder.DecodeBytes(payloadPart);
        var delivery = JsonSerializer.Deserialize(bytes, ContractJson.Default.Delivery)!;
        return delivery.Events.Select(e => Guid.Parse(e.Id)).ToList();
    }
}
