using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Serialization;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Integration.Tests;

internal sealed class IdentityWorkerFactory(
    string? connectionString,
    string workerSecretsPath,
    string expectedMigrationId,
    bool forwardToExternal = false,
    string? dbConnectionSecretName = null) : WebApplicationFactory<Sankrav.Identity.Worker.Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:IdentityDb", connectionString ?? string.Empty);
        builder.UseSetting("IdentityPlatform:ComponentName", "worker");
        builder.UseSetting("IdentityPlatform:ExpectedMigrationId", expectedMigrationId);
        builder.UseSetting("IdentityPlatform:ReadinessCacheSeconds", "5");
        builder.UseSetting("IdentityPlatform:RequireKeyRing", "false");
        builder.UseSetting("IdentityPlatform:RequireSigningKeys", "false");
        builder.UseSetting("IdentityPlatform:DatabaseSslMode", "Prefer");
        builder.UseSetting("IdentityPlatform:DatabaseConnectionSecretName", dbConnectionSecretName ?? string.Empty);
        builder.UseSetting("SecretStore:Provider", "LocalFile");
        builder.UseSetting("SecretStore:LocalStorePath", workerSecretsPath);
        builder.UseSetting("Delivery:ForwardToExternalSinks", forwardToExternal ? "true" : "false");
        builder.UseSetting("Delivery:SmtpHost", "127.0.0.1");
        builder.UseSetting("Delivery:SmtpPort", "1");
        builder.UseSetting("Delivery:SmsWebhookUri", "http://127.0.0.1:1/sms");
        builder.UseSetting("AllowedHosts", "localhost;127.0.0.1");
    }
}

[Collection(PostgresIntegrationGroup.Name)]
public sealed class WorkerIntegrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        $"sankrav-id-worker-int-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task Worker_StartsWithWorkerRuntimeRole_ReportsReady_AndProcessesPendingDeliveryRows()
    {
        var workerSecretsPath = Path.Combine(_tempDir, "worker-secrets.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, workerSecretsPath: workerSecretsPath);

        // Insert a pending delivery message as host_runtime, then verify Worker claims & marks it Delivered.
        var messageId = Guid.CreateVersion7();
        await using (var conn = new NpgsqlConnection(db.HostRuntimeConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand(
                """
                INSERT INTO public.identity_delivery_sink_messages
                    (id, channel, recipient, subject, body, correlation_id, status, attempt_count, created_at_utc, next_attempt_at_utc)
                VALUES
                    (@id, 'Email', 'alice@sankrav.test', 'Test', 'Hello', 'corr-1', 'Pending', 0, now(), now())
                """,
                conn);
            cmd.Parameters.AddWithValue("id", messageId);
            await cmd.ExecuteNonQueryAsync();
        }

        await using var factory = new IdentityWorkerFactory(
            db.WorkerRuntimeConnectionString,
            workerSecretsPath,
            db.LatestMigrationId);
        using var client = factory.CreateClient();

        var live = await client.GetAsync("/health/live");
        Assert.Equal(HttpStatusCode.OK, live.StatusCode);

        var ready = await client.GetAsync("/health/ready");
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        var readyPayload = await ready.Content.ReadFromJsonAsync(IdentityJsonContext.Default.PublicReadinessPayload);
        Assert.Equal("ready", readyPayload?.Status);
        Assert.Equal("worker", readyPayload?.Component);

        var loop = factory.Services.GetRequiredService<DeliveryLoopWorker>();
        _ = await loop.RunSinglePollAsync(CancellationToken.None);

        await using var verifyConn = new NpgsqlConnection(db.WorkerRuntimeConnectionString);
        await verifyConn.OpenAsync();
        await using var verifyCmd = new NpgsqlCommand(
            "SELECT status || ':' || attempt_count FROM public.identity_delivery_sink_messages WHERE id = @id",
            verifyConn);
        verifyCmd.Parameters.AddWithValue("id", messageId);
        var outcome = string.Empty;
        var deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (outcome != "Delivered:1" && DateTimeOffset.UtcNow < deadline)
        {
            outcome = (string?)await verifyCmd.ExecuteScalarAsync() ?? string.Empty;
            if (outcome != "Delivered:1")
            {
                await Task.Delay(50);
            }
        }

        Assert.Equal("Delivered:1", outcome);
    }

    [Fact]
    public async Task MissingConnectionSecret_AllowsLivenessAndRecoversWhenRepaired()
    {
        var path = Path.Combine(_tempDir, "worker-connection.json");
        var db = await fixture.CreateMigratedDatabaseAsync(workerSecretsPath: path);
        const string name = "identity--db-connection--worker";
        await using var factory = new IdentityWorkerFactory(null, path, db.LatestMigrationId, dbConnectionSecretName: name);
        using var client = factory.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/live")).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("/health/ready")).StatusCode);
        var store = factory.Services.GetRequiredService<Application.Common.Interfaces.ISecretStore>();
        Assert.False((await store.SetSecretAsync(name, db.WorkerRuntimeConnectionString, default)).IsError);
        factory.Services.GetRequiredService<Application.Features.Health.ReadinessCache>().Invalidate();
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/ready")).StatusCode);
    }

    [Fact]
    public async Task Worker_FailsReadinessWhenExpectedMigrationMissing()
    {
        var workerSecretsPath = Path.Combine(_tempDir, "worker-secrets.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, workerSecretsPath: workerSecretsPath);

        await using var factory = new IdentityWorkerFactory(
            db.WorkerRuntimeConnectionString,
            workerSecretsPath,
            expectedMigrationId: "20991231235959_Mismatch");
        using var client = factory.CreateClient();

        var ready = await client.GetAsync("/health/ready");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        var problem = await ready.Content.ReadFromJsonAsync(IdentityJsonContext.Default.PublicError);
        Assert.Equal(Errors.Platform.SchemaVersionMismatchCode, problem?.Code);
    }

    [Fact]
    public async Task Worker_ResolvesConnectionFromSecretStoreAndSchedulesRetryOnExternalDeliveryFailure()
    {
        var workerSecretsPath = Path.Combine(_tempDir, "worker-retry-secrets.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, workerSecretsPath: workerSecretsPath);

        // Store worker DB connection string in the secret store (Azure Private Endpoint pattern).
        var rawSecrets = await File.ReadAllTextAsync(workerSecretsPath);
        var secretDict = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(rawSecrets)!;
        secretDict["identity--db-connection--worker"] = db.WorkerRuntimeConnectionString;
        await File.WriteAllTextAsync(workerSecretsPath, System.Text.Json.JsonSerializer.Serialize(secretDict));

        var emailId = Guid.CreateVersion7();
        var smsId = Guid.CreateVersion7();
        await using (var conn = new NpgsqlConnection(db.HostRuntimeConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand(
                """
                INSERT INTO public.identity_delivery_sink_messages
                    (id, channel, recipient, subject, body, correlation_id, status, attempt_count, created_at_utc, next_attempt_at_utc)
                VALUES
                    (@eId, 'Email', 'alice@sankrav.test', 'Test', 'Hello', 'corr-e', 'Pending', 0, now(), now()),
                    (@sId, 'Sms', '+15550100003', '', 'OTP', 'corr-s', 'Pending', 0, now(), now())
                """,
                conn);
            cmd.Parameters.AddWithValue("eId", emailId);
            cmd.Parameters.AddWithValue("sId", smsId);
            await cmd.ExecuteNonQueryAsync();
        }

        await using var factory = new IdentityWorkerFactory(
            connectionString: null,
            workerSecretsPath,
            db.LatestMigrationId,
            forwardToExternal: true,
            dbConnectionSecretName: "identity--db-connection--worker");
        using var client = factory.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/ready")).StatusCode);

        const string verifySql =
            "SELECT count(*) FROM public.identity_delivery_sink_messages " +
            "WHERE id IN (@eId, @sId) AND status = 'Pending' AND attempt_count >= 1 AND next_attempt_at_utc > now()";

        long retriedCount = 0;
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        await using var verifyConn = new NpgsqlConnection(db.WorkerRuntimeConnectionString);
        await verifyConn.OpenAsync();
        while (retriedCount < 2 && DateTimeOffset.UtcNow < deadline)
        {
            await using var verifyCmd = new NpgsqlCommand(verifySql, verifyConn);
            verifyCmd.Parameters.AddWithValue("eId", emailId);
            verifyCmd.Parameters.AddWithValue("sId", smsId);
            retriedCount = Convert.ToInt64(await verifyCmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
            if (retriedCount < 2)
            {
                await Task.Delay(50);
            }
        }

        Assert.Equal(2L, retriedCount);
    }

    [Fact]
    public async Task EventDeliveryWorker_ListensToNotifyChannelsAndWakesWithoutError()
    {
        var workerSecretsPath = Path.Combine(_tempDir, "worker-events.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, workerSecretsPath: workerSecretsPath);
        await using var factory = new IdentityWorkerFactory(
            db.WorkerRuntimeConnectionString,
            workerSecretsPath,
            db.LatestMigrationId);
        using var client = factory.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/ready")).StatusCode);

        await Task.Delay(150);
        await using (var conn = new NpgsqlConnection(db.HostRuntimeConnectionString))
        {
            await conn.OpenAsync();
            const string notifySql = """
                SELECT pg_notify('identity_event_key_registry_changed', '1'),
                       pg_notify('identity_client_registry_changed', '1'),
                       pg_notify('identity_event_outbox_ready', '1');
                """;
            await using var cmd = new NpgsqlCommand(notifySql, conn);
            await cmd.ExecuteNonQueryAsync();
        }

        await Task.Delay(250);
        var eventWorker = factory.Services.GetRequiredService<EventDeliveryWorkerService>();
        Assert.Equal(0, await eventWorker.RunSingleCycleAsync(CancellationToken.None));
    }
}
