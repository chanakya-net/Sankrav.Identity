using System.Net;
using System.Text.Json;
using Sankrav.Identity.Domain.Enums;
using DotNet.Testcontainers.Builders;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Delivery;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class DeliveryLeaseTests(SharedPostgresFixture fixture)
{
    private static readonly IOptions<DeliveryOptions> Delivery = Options.Create(new DeliveryOptions
    {
        ForwardToExternalSinks = true,
        SmsWebhookUri = "https://sim.example.invalid/sms",
    });

    private static IdentityDbContext Context(string connection) =>
        new(new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(connection).Options);

    private static DeliveryOutboxProcessor CreateSut(IdentityDbContext db, IHttpClientFactory client) =>
        new(db, client, Delivery, TimeProvider.System);

    [Fact]
    public async Task Forwarding_UsesLocalSmtpAndSmsSimulators()
    {
        await using var mail = new ContainerBuilder("axllent/mailpit:v1.24")
            .WithPortBinding(1025, true)
            .WithPortBinding(8025, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r => r.ForPort(8025).ForPath("/api/v1/messages")))
            .Build();
        await using var sms = new ContainerBuilder("python:3.13-alpine")
            .WithCommand("python3", "-c", await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "infra/sms-simulator/server.py")))
            .WithPortBinding(8090, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r => r.ForPort(8090).ForPath("/health")))
            .Build();
        await Task.WhenAll(mail.StartAsync(), sms.StartAsync());
        var uri = $"http://{sms.Hostname}:{sms.GetMappedPublicPort(8090)}";
        var policy = Options.Create(new DeliveryOptions
        {
            ForwardToExternalSinks = true,
            LocalSmtp = true,
            SmtpHost = mail.Hostname,
            SmtpPort = mail.GetMappedPublicPort(1025),
            SmsWebhookUri = uri + "/sms",
        });
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var host = Context(db.HostRuntimeConnectionString);
        var now = DateTimeOffset.UtcNow;
        host.Add(DeliveryMessage.CreateEmail("local@sankrav.test", "mail-fixture", "message", "corr", now).Value);
        host.Add(DeliveryMessage.CreateSms("+15550100001", "sms-fixture", "corr", now).Value);
        await host.SaveChangesAsync();
        await using var worker = Context(db.WorkerRuntimeConnectionString);
        var processor = new DeliveryOutboxProcessor(worker, new HttpClients(), policy, TimeProvider.System);
        Assert.Equal(2, await processor.ProcessPendingBatchAsync(10, default));

        using var http = new HttpClient();
        Assert.Contains("sms-fixture", await http.GetStringAsync(new Uri(uri + "/messages")), StringComparison.Ordinal);
        var inbox = new Uri($"http://{mail.Hostname}:{mail.GetMappedPublicPort(8025)}/api/v1/messages");
        Assert.Contains("mail-fixture", await http.GetStringAsync(inbox), StringComparison.Ordinal);
    }

    private sealed class HttpClients : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    [Fact]
    public async Task ReclaimedMessage_StaleDispatcherCannotSetItPending()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var host = Context(db.HostRuntimeConnectionString);
        host.DeliveryMessages.Add(DeliveryMessage.CreateSms("+15550100001", "test", "corr", DateTimeOffset.UtcNow).Value);
        await host.SaveChangesAsync();
        await using var worker = Context(db.WorkerRuntimeConnectionString);
        using var client = new Simulator(async token =>
        {
            await host.Database.ExecuteSqlRawAsync(
                "UPDATE identity_delivery_sink_messages SET status='Delivered',delivered_at_utc=now() WHERE status='InProgress'", token);
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });
        var processor = CreateSut(worker, client);
        Assert.Equal(1, await processor.ProcessPendingBatchAsync(10, default));
        var saved = await host.DeliveryMessages.AsNoTracking().SingleAsync();
        Assert.Equal(DeliveryStatus.Delivered, saved.Status);
        Assert.NotNull(saved.DeliveredAtUtc);
        Assert.Equal(1, saved.AttemptCount);
    }

    [Fact]
    public async Task ExpiredLease_SecondProcessorClaimsAndFinishesBeforeFirstCompletes()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        await using var host = Context(db.HostRuntimeConnectionString);
        host.Add(DeliveryMessage.CreateSms("+15550100001", "test", "corr", now).Value);
        await host.SaveChangesAsync();
        await using var first = Context(db.WorkerRuntimeConnectionString);
        await using var second = Context(db.WorkerRuntimeConnectionString);
        using var accepted = new Simulator(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted)));
        using var stalled = new Simulator(async token =>
        {
            var early = new DeliveryOutboxProcessor(second, accepted, Delivery, new FixedClock(now.AddSeconds(119)));
            Assert.Equal(0, await early.ProcessPendingBatchAsync(1, token));
            var owner = new DeliveryOutboxProcessor(second, accepted, Delivery, new FixedClock(now.AddSeconds(121)));
            Assert.Equal(1, await owner.ProcessPendingBatchAsync(1, token));
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });
        var processor = new DeliveryOutboxProcessor(first, stalled, Delivery, new FixedClock(now));
        Assert.Equal(1, await processor.ProcessPendingBatchAsync(1, default));
        var row = await host.DeliveryMessages.AsNoTracking().SingleAsync();
        Assert.Equal(DeliveryStatus.Delivered, row.Status);
        Assert.Equal(now.AddSeconds(121), row.DeliveredAtUtc);
        Assert.Equal(2, row.AttemptCount);
    }

    private sealed class FixedClock(DateTimeOffset now, Action? beforeSend = null) : TimeProvider
    {
        private int _reads;
        public override DateTimeOffset GetUtcNow()
        {
            if (Interlocked.Increment(ref _reads) == 2)
            {
                beforeSend?.Invoke();
            }

            return now;
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task Shutdown_ReleasesOnlyUnstartedSinkReservations(int stopAt)
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var host = Context(db.HostRuntimeConnectionString);
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        for (var index = 0; index < 3; index++)
        {
            host.Add(DeliveryMessage.CreateSms("+15550100001", "test", "corr", now.AddSeconds(index - 3)).Value);
        }

        await host.SaveChangesAsync();
        await using var worker = Context(db.WorkerRuntimeConnectionString);
        using var stop = new CancellationTokenSource();
        var sends = 0;
        using var client = new Simulator(token =>
        {
            if (++sends < stopAt)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted));
            }

            stop.Cancel();
            return Task.FromCanceled<HttpResponseMessage>(token);
        });
        var clock = new FixedClock(now, stopAt == 0 ? stop.Cancel : null);
        var processor = new DeliveryOutboxProcessor(worker, client, Delivery, clock);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => processor.ProcessPendingBatchAsync(10, stop.Token));
        Assert.Equal(stopAt, sends);
        var rows = await host.DeliveryMessages.AsNoTracking().ToListAsync();
        Assert.Equal(3, rows.Count);
        Assert.Equal(Math.Max(0, stopAt - 1), rows.Count(row => row.Status == DeliveryStatus.Delivered && row.DeliveredAtUtc == now));
        Assert.Equal(stopAt == 0 ? 0 : 1, rows.Count(row => row.Status == DeliveryStatus.InProgress
            && row.NextAttemptAtUtc == now.AddMinutes(2) && row.AttemptCount == 1));
        Assert.Equal(3 - stopAt, rows.Count(row => row.Status == DeliveryStatus.Pending
            && row.NextAttemptAtUtc == now && row.AttemptCount == 0));
    }

    [Fact]
    public async Task AccountBatch_ShutdownStillAcknowledgesCompletedSends()
    {
        using var directory = new TemporaryDirectory();
        var path = Path.Combine(directory.Root, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: path);
        var secrets = new AccountSecrets(new LocalFileSecretStore(Options.Create(new SecretStoreOptions { LocalStorePath = path })));
        await using var host = Context(db.HostRuntimeConnectionString);
        var body = secrets.Seal("+15550100001", "test");
        await host.Database.ExecuteSqlAsync($"""
            INSERT INTO account_delivery(id,actor,sms,payload,due,expires)
            SELECT gen_random_uuid(),gen_random_uuid(),true,{body},now()-interval '1 second',now()+interval '1 hour'
            FROM generate_series(1,12)
            """);
        await using var database = NpgsqlDataSource.Create(db.WorkerRuntimeConnectionString);
        await using var worker = Context(db.WorkerRuntimeConnectionString);
        using var stop = new CancellationTokenSource();
        using var client = new CancellationBarrier();
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var processor = new AccountDelivery(
            database,
            secrets,
            CreateSut(worker, client),
            Delivery,
            Options.Create(new AccountOptions { SmsEnabled = true }),
            new FixedClock(now));
        var processing = processor.ProcessPendingBatchAsync(12, stop.Token);
        try
        {
            await client.AfterFirstCompletion.Task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            await stop.CancelAsync();
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => processing);
        await using var counts = database.CreateCommand("""
            SELECT count(*), count(*) FILTER (WHERE lease IS NOT NULL), count(*) FILTER (WHERE id=@sent),
              count(*) FILTER (WHERE attempts=1 AND due=@retry), count(*) FILTER (WHERE attempts=0 AND due=@now)
            FROM account_delivery
            """);
        counts.Parameters.AddWithValue("sent", client.AcceptedId);
        counts.Parameters.AddWithValue("retry", now.AddSeconds(30));
        counts.Parameters.AddWithValue("now", now);
        await using var reader = await counts.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Equal(11, reader.GetInt64(0));
        Assert.Equal(0, reader.GetInt64(1));
        Assert.Equal(0, reader.GetInt64(2));
        Assert.Equal(4, reader.GetInt64(3));
        Assert.Equal(7, reader.GetInt64(4));
    }

    private sealed class CancellationBarrier : HttpMessageHandler, IHttpClientFactory
    {
        private int _sends;
        public TaskCompletionSource AfterFirstCompletion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Guid AcceptedId { get; private set; }
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var count = Interlocked.Increment(ref _sends);
            if (count == 1)
            {
                var json = await request.Content!.ReadAsStringAsync(cancellationToken);
                using var body = JsonDocument.Parse(json);
                AcceptedId = body.RootElement.EnumerateObject().Single(p =>
                    string.Equals(p.Name, "correlationId", StringComparison.OrdinalIgnoreCase)).Value.GetString() is { } id
                    ? Guid.ParseExact(id, "N") : throw new InvalidOperationException();
                return new HttpResponseMessage(HttpStatusCode.Accepted);
            }

            // Four workers can only enter the fifth send once the first result has been recorded.
            if (count == 5)
            {
                AfterFirstCompletion.SetResult();
            }

            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException("The test must cancel all other sends.");
        }
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        public string Root { get; } = Directory.CreateTempSubdirectory().FullName;
        public void Dispose() => Directory.Delete(Root, true);
    }

    private sealed class Simulator(Func<CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler, IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(cancellationToken);
    }
}
