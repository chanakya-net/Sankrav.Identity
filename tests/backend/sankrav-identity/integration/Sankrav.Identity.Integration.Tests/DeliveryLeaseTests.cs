using System.Net;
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
            .WithWaitStrategy(Wait.ForUnixContainer().UntilExternalTcpPortIsAvailable(8025))
            .Build();
        await using var sms = new ContainerBuilder("python:3.13-alpine")
            .WithCommand("python3", "-c", await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "infra/sms-simulator/server.py")))
            .WithPortBinding(8090, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilExternalTcpPortIsAvailable(8090))
            .Build();
        await Task.WhenAll(mail.StartAsync(), sms.StartAsync());
        var uri = $"http://{sms.Hostname}:{sms.GetMappedPublicPort(8090)}";
        var policy = Options.Create(new DeliveryOptions
        {
            ForwardToExternalSinks = true,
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
        Assert.NotNull((await host.DeliveryMessages.AsNoTracking().SingleAsync()).DeliveredAtUtc);
    }

    [Fact]
    public async Task Shutdown_ReleasesOnlyUnstartedSinkReservations()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var host = Context(db.HostRuntimeConnectionString);
        var now = DateTimeOffset.UtcNow;
        for (var index = 0; index < 3; index++)
        {
            host.DeliveryMessages.Add(DeliveryMessage.CreateSms("+15550100001", "test", "corr", now).Value);
        }

        await host.SaveChangesAsync();
        await using var worker = Context(db.WorkerRuntimeConnectionString);
        using var stop = new CancellationTokenSource();
        using var client = new Simulator(token =>
        {
            stop.Cancel();
            return Task.FromCanceled<HttpResponseMessage>(token);
        });
        var processor = CreateSut(worker, client);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => processor.ProcessPendingBatchAsync(10, stop.Token));
        var attempts = await host.DeliveryMessages.AsNoTracking().Select(x => x.AttemptCount).OrderBy(x => x).ToListAsync();
        Assert.Equal([0, 0, 1], attempts);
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
        var sends = 0;
        using var client = new Simulator(token =>
        {
            if (Interlocked.Increment(ref sends) == 1)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted));
            }

            return CancelAsync(token);
        });
        var processor = new AccountDelivery(
            database,
            secrets,
            CreateSut(worker, client),
            Delivery,
            Options.Create(new AccountOptions { SmsEnabled = true }),
            TimeProvider.System);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => processor.ProcessPendingBatchAsync(12, stop.Token));
        await using var count = database.CreateCommand("SELECT count(*) FROM account_delivery WHERE lease IS NULL");
        Assert.Equal(11L, await count.ExecuteScalarAsync());

        async Task<HttpResponseMessage> CancelAsync(CancellationToken token)
        {
            await Task.Delay(100, token);
            await stop.CancelAsync();
            return await Task.FromCanceled<HttpResponseMessage>(token);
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
