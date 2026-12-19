using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class AccountLoadTests(SharedPostgresFixture fixture) : IAsyncLifetime
{
    private static readonly RequestOrigin Origin = new("test", "network");
    private const string Email = "pressure@sankrav.test";
    private const string Password = "synthetic phrase for local testing";
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;
    private IdentityHostFactory _root = null!;
    private WebApplicationFactory<Host.Program> _host = null!;
    private IServiceScope _scope = null!;
    private IAccountOperations Accounts => _scope.ServiceProvider.GetRequiredService<IAccountOperations>();

    public async ValueTask InitializeAsync()
    {
        var path = Path.Combine(_temp, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: path);
        _root = new IdentityHostFactory(db.HostRuntimeConnectionString, path, db.LatestMigrationId, new QueryCountInterceptor());
        _host = _root.WithWebHostBuilder(b =>
        {
            b.UseSetting("Accounts:HashConcurrency", "1");
            b.UseSetting("Accounts:HashQueue", "0");
            b.UseSetting("Accounts:NetworkPerMinute", "500");
            b.UseSetting("Accounts:AccountPerMinute", "500");
        });
        _scope = _host.Services.CreateScope();
        var proof = await IssueAsync(Email);
        Assert.False((await Accounts.VerifyAsync(proof, Origin, default)).IsError);
    }

    private async Task<Proof> IssueAsync(string email)
    {
        var request = new ProofRequest(ProofPurpose.Enrollment, email, Origin, new Registration("Test", "en", true), Password);
        var id = (await Accounts.RequestAsync(request, default)).Value;
        var services = _scope.ServiceProvider;
        var db = services.GetRequiredService<NpgsqlDataSource>();
        await using var cmd = db.CreateCommand("SELECT payload FROM account_delivery WHERE id=@id");
        cmd.Parameters.AddWithValue("id", id);
        var bytes = Assert.IsType<byte[]>(await cmd.ExecuteScalarAsync());
        var message = services.GetRequiredService<AccountSecrets>().Open(bytes);
        return new Proof(id, ProofPurpose.Enrollment, message.Body.Split('\n')[0][^6..]);
    }

    public async ValueTask DisposeAsync()
    {
        _scope?.Dispose();
        if (_root is not null)
        {
            await _root.DisposeAsync();
        }

        Directory.Delete(_temp, true);
    }

    private static MeterListener ObserveHashes(Action<double> observe)
    {
        var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, consumer) =>
        {
            if (instrument.Name == "identity.hash.ms")
            {
                consumer.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>((_, duration, _, _) => observe(duration));
        listener.Start();
        return listener;
    }

    [Fact]
    public async Task FullGate_ShedsExcessWhileHealthRemainsResponsiveAndResetWinsRace()
    {
        using var client = _host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://accounts.sankrav.test"),
        });
        using var warmup = await client.GetAsync("/health/ready");
        using var release = new ManualResetEventSlim();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = ObserveHashes(_ =>
        {
            started.TrySetResult();
            release.Wait(TimeSpan.FromSeconds(10));
        });
        var first = Task.Run(() => Accounts.SignInAsync(Email, Password, Origin, default));
        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var denied = await Accounts.SignInAsync(Email, Password, Origin, default);
            Assert.Equal(Errors.Account.Unavailable, denied.FirstError);
            using var ready = await client.GetAsync("/health/ready").WaitAsync(TimeSpan.FromSeconds(2));
            Assert.True(ready.IsSuccessStatusCode);
            var db = _scope.ServiceProvider.GetRequiredService<NpgsqlDataSource>();
            await using var cmd = db.CreateCommand("""
                UPDATE "AspNetUsers" SET security_revision=security_revision+1,"SecurityStamp"=gen_random_uuid()::text,
                  "PasswordHash"=NULL WHERE "Id"=(SELECT actor FROM account_contact WHERE original=@email)
                """);
            cmd.Parameters.AddWithValue("email", Email);
            Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
        }
        finally
        {
            release.Set();
        }

        Assert.Equal(Errors.Account.Invalid, (await first).FirstError);
    }

    [Fact]
    public async Task MixedSignIn_MeasuresHashingSeparatelyAndBoundsProcessAllocations()
    {
        var hash = new List<double>();
        var success = new List<double>();
        var reject = new List<double>();
        var unknown = new List<double>();
        var overhead = new List<double>();
        var verify = new List<double>();
        using var listener = ObserveHashes(hash.Add);
        var allocated = GC.GetTotalAllocatedBytes(true);
        for (var i = 0; i < 60; i++)
        {
            var start = Stopwatch.GetTimestamp();
            var attempt = await Accounts.SignInAsync(
                i % 3 == 2 ? "missing@sankrav.test" : Email,
                i % 3 == 1 ? "wrong" : Password,
                Origin,
                default);
            var ms = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            Assert.Equal(i % 3 != 0, attempt.IsError);
            (i % 3 == 0 ? success : i % 3 == 1 ? reject : unknown).Add(ms);
            overhead.Add(ms - hash[^1]);
        }

        var signInBytes = (GC.GetTotalAllocatedBytes(true) - allocated) / 60;
        long verifyBytes = 0;
        for (var i = 0; i < 20; i++)
        {
            var proof = await IssueAsync($"load-{i}@sankrav.test");
            var before = GC.GetTotalAllocatedBytes(true);
            var start = Stopwatch.GetTimestamp();
            var result = await Accounts.VerifyAsync(proof, Origin, default);
            verify.Add(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
            verifyBytes += GC.GetTotalAllocatedBytes(true) - before;
            Assert.False(result.IsError);
        }

        var report = new[]
        {
            Summary("success", success),
            Summary("wrong", reject),
            Summary("unknown", unknown),
            Summary("hash", hash),
            Summary("excluding-hash", overhead),
            Summary("verify", verify),
            $"Process bytes/op sign-in={signInBytes} verify={verifyBytes / 20}",
        };
        foreach (var line in report)
        {
            Console.WriteLine(line);
        }

        Assert.InRange(signInBytes, 1, 512_000);
        Assert.InRange(verifyBytes / 20, 1, 512_000);
    }

    [Fact]
    public void HotPath_AllocationsStayBounded()
    {
        var services = _scope.ServiceProvider;
        var normalizer = services.GetRequiredService<ContactNormalizer>();
        var keys = services.GetRequiredService<AccountSecrets>();
        const int count = 10000;
        _ = normalizer.Parse(Email);
        _ = keys.Digest("test", Email);
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < count; i++)
        {
            _ = normalizer.Parse(Email);
        }

        var normalized = (GC.GetAllocatedBytesForCurrentThread() - before) / count;
        before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < count; i++)
        {
            _ = keys.Digest("test", Email);
        }

        var digest = (GC.GetAllocatedBytesForCurrentThread() - before) / count;
        Console.WriteLine($"Bytes/op normalization={normalized} proof={digest}");
        Assert.InRange(normalized, 1, 4096);
        Assert.InRange(digest, 1, 1024);
    }

    private static string Summary(string label, List<double> data)
    {
        data.Sort();
        var p95 = (int)Math.Ceiling(data.Count * .95) - 1;
        return $"{label} n={data.Count} ms median={data[data.Count / 2]:F2} p95={data[p95]:F2} p99={data[^1]:F2}";
    }
}
