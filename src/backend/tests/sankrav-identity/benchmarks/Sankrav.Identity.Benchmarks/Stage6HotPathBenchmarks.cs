using System.Security.Cryptography;
using System.Text.Json;
using BenchmarkDotNet.Attributes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Benchmarks;

[MemoryDiagnoser]
public class Stage6HotPathBenchmarks : IDisposable
{
    public const long MaxStatusBatch10BytesPerOp = 8_192;
    public const long MaxEventEnvelope1BytesPerOp = 6_144;
    public const long MaxEventEnvelope100BytesPerOp = 131_072;
    public const long MaxLogoutTokenBytesPerOp = 6_144;

    private static readonly DateTimeOffset Now = new(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
    private readonly EventSigningMaterial _signingKey = new("ekid-bench-2026-01", RSA.Create(2048));
    private readonly string _statusRequestJson;
    private readonly StatusResponse _statusResponse;
    private readonly DeliverySignRequest _singleEventRequest;
    private readonly DeliverySignRequest _hundredEventsRequest;
    private readonly LogoutTokenSignRequest _logoutRequest;

    public Stage6HotPathBenchmarks()
    {
        var bindings = new Binding[10];
        var statuses = new Status[10];
        var exp = Now.AddDays(14).ToUnixTimeSeconds();
        for (var i = 0; i < 10; i++)
        {
            var sub = $"20000000-0000-0000-0000-0000000000{i:D2}";
            bindings[i] = new Binding(sub, $"sid-bench-{i}");
            statuses[i] = new Status(true, Revision: 2, ExpiresAt: exp, ContactVersion: 1);
        }

        _statusRequestJson = JsonSerializer.Serialize(new StatusRequest(bindings), ContractJson.Default.StatusRequest);
        _statusResponse = new StatusResponse(statuses);

        var rows100 = new OutboxEventRow[100];
        var actor = Guid.Parse("20000000-0000-0000-0000-000000000001");
        for (var i = 0; i < 100; i++)
        {
            rows100[i] = new OutboxEventRow(
                Guid.NewGuid(),
                "retail",
                i + 1,
                actor,
                LifecycleEventTypes.SessionRevoked,
                Now,
                1,
                $"{{\"sid\":\"sid-bench-{i}\",\"reason\":\"sign_out_here\"}}",
                1,
                null,
                "session",
                $"sid-bench-{i}",
                0);
        }

        _singleEventRequest = new DeliverySignRequest(
            "https://accounts.sankrav.test", "retail", [rows100[0]], Now, 300);
        _hundredEventsRequest = new DeliverySignRequest(
            "https://accounts.sankrav.test", "retail", rows100, Now, 300);
        _logoutRequest = new LogoutTokenSignRequest(
            "https://accounts.sankrav.test", "retail-web-local", "sid-bench-0", actor.ToString("D"),
            "jti-bench-1", Now, 120);
    }

    [Benchmark]
    public string StatusBatch10RoundTrip()
    {
        _ = JsonSerializer.Deserialize(_statusRequestJson, ContractJson.Default.StatusRequest);
        return JsonSerializer.Serialize(_statusResponse, ContractJson.Default.StatusResponse);
    }

    [Benchmark]
    public string SignEventEnvelope1() => EventEnvelopeSigner.SignDelivery(_singleEventRequest, _signingKey).Value;

    [Benchmark]
    public string SignEventEnvelope100() => EventEnvelopeSigner.SignDelivery(_hundredEventsRequest, _signingKey).Value;

    [Benchmark]
    public string SignLogoutToken() => EventEnvelopeSigner.SignLogoutToken(_logoutRequest, _signingKey).Value;

    public static bool RunAllocationGate(Func<int, Action, (long BytesPerOp, double UsPerOp)> measure)
    {
        ArgumentNullException.ThrowIfNull(measure);
        using var bench = new Stage6HotPathBenchmarks();
        for (var i = 0; i < 100; i++)
        {
            _ = bench.StatusBatch10RoundTrip();
            _ = bench.SignEventEnvelope1();
            _ = bench.SignLogoutToken();
        }

        for (var i = 0; i < 20; i++)
        {
            _ = bench.SignEventEnvelope100();
        }

        var (statusBytes, statusUs) = measure(5_000, () => _ = bench.StatusBatch10RoundTrip());
        var (env1Bytes, env1Us) = measure(1_000, () => _ = bench.SignEventEnvelope1());
        var (env100Bytes, env100Us) = measure(200, () => _ = bench.SignEventEnvelope100());
        var (logoutBytes, logoutUs) = measure(1_000, () => _ = bench.SignLogoutToken());

        Console.WriteLine(
            $"Stage6StatusBatch10Json: {statusBytes} B/op ({statusUs:F2} us/op, limit {MaxStatusBatch10BytesPerOp} B/op)");
        Console.WriteLine(
            $"Stage6EventEnvelopeSign1: {env1Bytes} B/op ({env1Us:F2} us/op, limit {MaxEventEnvelope1BytesPerOp} B/op)");
        Console.WriteLine(
            $"Stage6EventEnvelopeSign100: {env100Bytes} B/op ({env100Us:F2} us/op, limit {MaxEventEnvelope100BytesPerOp} B/op)");
        Console.WriteLine(
            $"Stage6LogoutTokenSign: {logoutBytes} B/op ({logoutUs:F2} us/op, limit {MaxLogoutTokenBytesPerOp} B/op)");

        return statusBytes <= MaxStatusBatch10BytesPerOp
            && env1Bytes <= MaxEventEnvelope1BytesPerOp
            && env100Bytes <= MaxEventEnvelope100BytesPerOp
            && logoutBytes <= MaxLogoutTokenBytesPerOp;
    }

    [GlobalCleanup]
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (disposing)
        {
            _signingKey.Dispose();
        }
    }
}
