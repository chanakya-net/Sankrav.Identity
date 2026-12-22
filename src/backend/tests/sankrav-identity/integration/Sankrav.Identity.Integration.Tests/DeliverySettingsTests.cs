using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Worker.Services;
using static Sankrav.Identity.Integration.Tests.OperatorAdminTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class DeliverySettingsTests(SharedPostgresFixture fixture)
{
    private const string Route = "settings/event-delivery";
    private const string Grant = "settings.manage";

    [Fact]
    public async Task CustomMinutes_NotifyTwoRunningWorkersRestoreDefaultAndRecoverMissedNotification()
    {
        using var directory = new WorkerFolder();
        var path = Path.Combine(directory.FullName, "worker.json");
        var db = await fixture.CreateMigratedDatabaseAsync(workerSecretsPath: path);
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync(database: db);
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var initial = await browser.GetFromJsonAsync<JsonElement>(Route);
        Assert.Equal(0, initial.GetProperty("applied").GetInt32());
        Assert.Equal(1, initial.GetProperty("expected").GetInt32());
        Assert.Equal(10, initial.GetProperty("idleFallbackMinutes").GetInt32());

        await using var first = new IdentityWorkerFactory(db.WorkerRuntimeConnectionString, path, db.LatestMigrationId);
        await using var second = new IdentityWorkerFactory(db.WorkerRuntimeConnectionString, path, db.LatestMigrationId);
        var a = first.Services.GetRequiredService<EventDeliveryWorkerService>();
        var b = second.Services.GetRequiredService<EventDeliveryWorkerService>();
        await WaitForVersionAsync(a, b, 1);
        var version = 1;
        foreach (var minutes in new[] { 15, 22, 10 })
        {
            var change = new DeliverySettingChange(Guid.NewGuid(), version, minutes, "Adjust idle scanning");
            await ProveAsync(app, browser, Grant, change.OperationId, change.Intent);
            var altered = change with { IdleFallbackMinutes = 999 };
            Assert.Equal(HttpStatusCode.Forbidden, (await browser.PutAsJsonAsync(Route, altered)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await browser.PutAsJsonAsync(Route, change)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await browser.PutAsJsonAsync(Route, change)).StatusCode);
            Assert.Equal(HttpStatusCode.Conflict, (await browser.PutAsJsonAsync(Route, altered)).StatusCode);
            version++;
            await WaitForVersionAsync(a, b, version);
            var state = await browser.GetFromJsonAsync<JsonElement>(Route);
            Assert.Equal(version, state.GetProperty("version").GetInt32());
            Assert.Equal(minutes, state.GetProperty("idleFallbackMinutes").GetInt32());
            // These in-process services share a machine identity. Check each above.
            Assert.Equal(1, state.GetProperty("applied").GetInt32());
        }

        var stale = new DeliverySettingChange(Guid.NewGuid(), 1, 11, "Stale version");
        await ProveAsync(app, browser, Grant, stale.OperationId, stale.Intent);
        Assert.Equal(HttpStatusCode.Conflict, (await browser.PutAsJsonAsync(Route, stale)).StatusCode);
        await using var owner = NpgsqlDataSource.Create(app.Owner);
        await using var count = owner.CreateCommand("SELECT count(*) FROM admin.audit WHERE action='settings.event-delivery'");
        Assert.Equal(3L, await count.ExecuteScalarAsync());

        await app.SqlAsync("INSERT INTO identity_delivery_setting(version,idle_fallback_minutes) VALUES (5,22)");
        await WaitForVersionAsync(a, b, 5, 30);
        await using var newWorker = new IdentityWorkerFactory(db.WorkerRuntimeConnectionString, path, db.LatestMigrationId);
        await WaitForVersionAsync(a, newWorker.Services.GetRequiredService<EventDeliveryWorkerService>(), 5);
    }

    [Fact]
    public async Task EmptyRegistryLoadsTheDefaultWithoutCreatingAnApplication()
    {
        using var directory = new WorkerFolder();
        var path = Path.Combine(directory.FullName, "worker.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false, workerSecretsPath: path);
        await using var factory = new IdentityWorkerFactory(db.WorkerRuntimeConnectionString, path, db.LatestMigrationId);
        var worker = factory.Services.GetRequiredService<EventDeliveryWorkerService>();
        await WaitForVersionAsync(worker, worker, 1);
        await using var source = NpgsqlDataSource.Create(db.WorkerRuntimeConnectionString);
        await using var read = source.CreateCommand("""
            SELECT idle_fallback_minutes FROM identity_delivery_setting
            WHERE NOT EXISTS (SELECT FROM identity_client_registrations)
            """);
        Assert.Equal(10, await read.ExecuteScalarAsync());
        Assert.Equal(0, worker.ProcessedCount);
    }

    [Fact]
    public async Task SettingHealthReportsColdFailureAndDegradedRefreshThenRecoversWithoutRestart()
    {
        using var directory = new WorkerFolder();
        var path = Path.Combine(directory.FullName, "worker.json");
        var db = await fixture.CreateMigratedDatabaseAsync(workerSecretsPath: path);
        await using var owner = NpgsqlDataSource.Create(db.DeployerConnectionString);
        await using var deny = owner.CreateCommand("""
            REVOKE SELECT ON identity_delivery_setting FROM identity_worker_runtime;
            SELECT pg_notify('identity_delivery_setting_changed','');
            """);
        await using var allow = owner.CreateCommand("""
            GRANT SELECT ON identity_delivery_setting TO identity_worker_runtime;
            SELECT pg_notify('identity_delivery_setting_changed','');
            """);
        await deny.ExecuteNonQueryAsync();
        await using var factory = new IdentityWorkerFactory(db.WorkerRuntimeConnectionString, path, db.LatestMigrationId);
        using var client = factory.CreateClient();
        var worker = factory.Services.GetRequiredService<EventDeliveryWorkerService>();
        await WaitForHealthAsync(client, "unloaded");
        Assert.Equal(0, worker.SettingVersion);
        await using var observations = owner.CreateCommand("SELECT count(*) FROM identity_delivery_observation");
        Assert.Equal(0L, await observations.ExecuteScalarAsync());

        await allow.ExecuteNonQueryAsync();
        await WaitForHealthAsync(client, "healthy");
        Assert.Equal(1, worker.SettingVersion);
        await deny.ExecuteNonQueryAsync();
        await WaitForHealthAsync(client, "degraded");
        Assert.Equal(1, worker.SettingVersion);
        await using var set = owner.CreateCommand("INSERT INTO identity_delivery_setting(version,idle_fallback_minutes) VALUES(2,22)");
        await set.ExecuteNonQueryAsync();
        await allow.ExecuteNonQueryAsync();
        await WaitForHealthAsync(client, "healthy");
        Assert.Equal(2, worker.SettingVersion);
    }

    [Fact]
    public async Task WorkerConnectionReadsAgainAfterRepeatedRefusals()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var owner = NpgsqlDataSource.Create(db.DeployerConnectionString);
        await using var deny = owner.CreateCommand("REVOKE SELECT ON identity_delivery_setting FROM identity_worker_runtime");
        await using var allow = owner.CreateCommand("GRANT SELECT ON identity_delivery_setting TO identity_worker_runtime");
        // One connection, so every read reuses the session that was refused.
        var options = new IdentityPlatformOptions { WorkerDbPoolMaxSize = 1, DatabaseSslMode = "Prefer" };
        await using var worker = NpgsqlDataSource.Create(
            ConnectionStringPolicy.ApplyRuntimeBounds(db.WorkerRuntimeConnectionString, DatabaseRoleKind.WorkerRuntime, options));
        await using var read = worker.CreateCommand("SELECT max(version) FROM public.identity_delivery_setting");

        await deny.ExecuteNonQueryAsync();
        for (var refusal = 0; refusal < 6; refusal++)
        {
            var refused = await Assert.ThrowsAsync<PostgresException>(() => read.ExecuteScalarAsync());
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, refused.SqlState);
        }

        await allow.ExecuteNonQueryAsync();
        Assert.Equal(1L, await read.ExecuteScalarAsync());
    }

    private static async Task WaitForHealthAsync(HttpClient client, string expected)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        while (true)
        {
            using var response = await client.GetAsync("/health/event-delivery", timeout.Token);
            if (await response.Content.ReadAsStringAsync(timeout.Token) == expected)
            {
                Assert.Equal(expected == "healthy" ? HttpStatusCode.OK : HttpStatusCode.ServiceUnavailable, response.StatusCode);
                using var ready = await client.GetAsync("/health/ready", timeout.Token);
                Assert.Equal(expected, Assert.Single(ready.Headers.GetValues("X-Identity-Delivery-Setting")));
                return;
            }
            await Task.Delay(100, timeout.Token);
        }
    }

    [Fact]
    public async Task RejectsInvalidIntervalsAndUnauthorizedEdits()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var change = new DeliverySettingChange(Guid.NewGuid(), 1, 22, "No proof");
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PutAsJsonAsync(Route, change)).StatusCode);
        foreach (var value in new object[] { 0, -1, "", "5", "xx", 1.5, 2147483648L })
        {
            var body = new { change.OperationId, change.ExpectedVersion, idleFallbackMinutes = value, change.Reason };
            Assert.Equal(HttpStatusCode.BadRequest, (await browser.PutAsJsonAsync(Route, body)).StatusCode);
        }

        await using var restricted = await new OperatorAdminTests(fixture).CreateSutAsync(readOnly: true);
        using var other = restricted.Browser();
        await StartAsync(other);
        await LoginAsync(other, restricted.Credentials());
        Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.PutAsJsonAsync(Route, change)).StatusCode);
    }

    private sealed class WorkerFolder : IDisposable
    {
        public string FullName { get; } = Directory.CreateTempSubdirectory().FullName;
        public void Dispose() => Directory.Delete(FullName, recursive: true);
    }

    private static async Task WaitForVersionAsync(
        EventDeliveryWorkerService first, EventDeliveryWorkerService second, long version, int seconds = 5)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        while (first.SettingVersion != version || second.SettingVersion != version)
        {
            await Task.Delay(50, timeout.Token);
        }
    }
}
