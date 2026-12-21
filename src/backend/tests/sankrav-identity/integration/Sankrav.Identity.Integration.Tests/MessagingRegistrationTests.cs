using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Secrets;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class MessagingRegistrationTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _temp = Directory.CreateTempSubdirectory().FullName;

    [Fact]
    public async Task LocalUpgradeAddsInvitationCredentialAndPreservesEveryExistingKeyOnRetry()
    {
        var path = Path.Combine(_temp, "host.json");
        var options = new SecretStoreOptions
        {
            LocalStorePath = path,
            ActiveSigningKeyId = "kid-local-2026-01",
            ActiveEncryptionKeyId = "enc-local-2026-01",
            ActiveDataProtectionKeyId = "dp-local-2026-01",
        };
        var store = new LocalFileSecretStore(Options.Create(options));
        await PlatformSeeder.BootstrapHostLocalSecretsAsync(store, options, default);
        var before = JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(path))!;
        const string invitation = "identity--product-invitation--messages-sim-web-local";
        Assert.True(before.Remove(invitation));
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(before));
        await PlatformSeeder.BootstrapHostLocalSecretsAsync(store, options, default);
        var added = await store.GetSecretAsync(invitation, default);
        Assert.False(added.IsError);
        Assert.True(added.Value.Length >= 32);
        await PlatformSeeder.BootstrapHostLocalSecretsAsync(store, options, default);
        before[invitation] = added.Value;
        var after = JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(path))!;
        Assert.Equal(before.Count, after.Count);
        Assert.All(before, pair => Assert.True(after[pair.Key] == pair.Value));
    }

    [Fact]
    public async Task SimulationCredentialsAreIsolatedAndDisabledMetaTestDoesNotBlockServiceAuthentication()
    {
        var hostPath = Path.Combine(_temp, "host.json");
        var workerPath = Path.Combine(_temp, "worker.json");
        var db = await fixture.CreateMigratedDatabaseAsync(hostSecretsPath: hostPath, workerSecretsPath: workerPath);
        var hostStore = new LocalFileSecretStore(Options.Create(new SecretStoreOptions { LocalStorePath = hostPath }));
        var workerStore = new LocalFileSecretStore(Options.Create(new SecretStoreOptions { LocalStorePath = workerPath }));
        var values = new HashSet<string>(StringComparer.Ordinal);
        foreach (var product in new[] { "messages-sim", "messages-metatest", "garage" })
        {
            foreach (var name in new[]
            {
                "identity--code-redemption--" + product + "-web-local",
                "identity--product-invitation--" + product + "-web-local",
                "identity--status-query--" + product,
                "identity--product-signal--" + product,
            })
            {
                var credential = await hostStore.GetSecretAsync(name, default);
                Assert.False(credential.IsError);
                Assert.True(values.Add(credential.Value));
                Assert.True((await workerStore.GetSecretAsync(name, default)).IsError);
            }
            var eventName = "identity--event-delivery--" + product;
            var delivery = await workerStore.GetSecretAsync(eventName, default);
            Assert.False(delivery.IsError);
            Assert.True(values.Add(delivery.Value));
            Assert.True((await hostStore.GetSecretAsync(eventName, default)).IsError);
        }

        var metaStatus = (await hostStore.GetSecretAsync("identity--status-query--messages-metatest", default)).Value;
        var simStatus = (await hostStore.GetSecretAsync("identity--status-query--messages-sim", default)).Value;
        // Prove absence of a disabled product credential doesn't affect an enabled product.
        var local = JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(hostPath))!;
        local.Remove("identity--status-query--messages-metatest");
        await File.WriteAllTextAsync(hostPath, JsonSerializer.Serialize(local));
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var http = host.CreateClient();
        var body = JsonSerializer.Serialize(new StatusRequest([new Binding(Guid.NewGuid().ToString("D"), "unknown")]),
            ContractJson.Default.StatusRequest);
        using var enabled = await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(http, "/api/v1/status", body, simStatus);
        Assert.Equal(HttpStatusCode.OK, enabled.StatusCode);
        using var disabled = await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(http, "/api/v1/status", body, metaStatus);
        Assert.Equal(HttpStatusCode.Unauthorized, disabled.StatusCode);
        await using var source = NpgsqlDataSource.Create(db.WorkerRuntimeConnectionString);
        using var cache = new ProductEndpointCache(source, TimeProvider.System);
        var sim = Assert.IsType<ProductDeliveryEndpoints>(await cache.GetAsync("messages-sim", default));
        Assert.Equal("https://messages.sankrav.test:5187/internal/identity/events", sim.EventEndpointUri);
        var meta = Assert.IsType<ProductDeliveryEndpoints>(await cache.GetAsync("messages-metatest", default));
        Assert.Equal("https://messages-meta.sankrav.test:5188/internal/identity/events", meta.EventEndpointUri);
        Assert.Equal("messages-metatest-web-local", Assert.Single(meta.LogoutTargets).ClientId);
    }

    public void Dispose() => Directory.Delete(_temp, recursive: true);
}
