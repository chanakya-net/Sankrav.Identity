using System.Net;
using Azure;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Configuration;
using Npgsql;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Publisher;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class BrokerPublisherTests(SharedPostgresFixture fixture)
{
    private const string Delivery = "identity--event-delivery--new-product";
    private static readonly CancellationToken Token = CancellationToken.None;
    private static readonly PublishingCandidate Candidate = new(
        new ClientRegistrationSpec(Guid.NewGuid().ToString(), "new-web", "new-product", "web", "test", "confidential",
            "New app", ["https://web.test/callback"], ["https://web.test/logout"], "https://receiver.test/logout",
            "https://receiver.test/events", ["openid"], ["new-web"], "team", true, "proposer"),
        "https://issuer.test", "workload", Guid.NewGuid(), false, 1, false, false, false, null, 0, Guid.NewGuid(), 0, "reason");

    private static CredentialBroker CreateSut(SecretClient host, SecretClient worker) =>
        new(new ProductStores("", host, worker));

    [Fact]
    public async Task VaultProvisioning_ReusesCrashReceipts_SeparatesPurposesAndRetiresVersions()
    {
        var database = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        await using var db = new NpgsqlConnection(database.DeployerConnectionString);
        await db.OpenAsync();
        var host = Substitute.For<SecretClient>();
        var worker = Substitute.For<SecretClient>();
        var broker = CreateSut(host, worker);
        var response = Substitute.For<Response>();
        var version = new SecretProperties(Delivery) { Enabled = true };
        var pages = AsyncPageable<SecretProperties>.FromPages([Page<SecretProperties>.FromValues([version], null, response)]);
        var existing = new KeyVaultSecret(Delivery, new string('c', 48));
        worker.GetPropertiesOfSecretVersionsAsync(Delivery, Token).Returns(pages);
        worker.GetSecretAsync(Delivery, null, Token).Returns(Response.FromValue(existing, response));
        host.GetSecretAsync(Arg.Any<string>(), null, Token).Throws(new RequestFailedException(404, "new"));
        var prepared = await broker.PrepareAsync(db, Candidate, true, Token);
        Assert.Equal(4, prepared.Count);
        Assert.Equal(CredentialBroker.Hash(existing.Value), prepared[Delivery]);
        Assert.Equal(existing.Value, await broker.ReadAsync(Delivery, Token));
        await worker.DidNotReceiveWithAnyArgs().SetSecretAsync(default!, "", Token);
        await host.Received(3).SetSecretAsync(Arg.Any<string>(), Arg.Any<string>(), Token);
        await host.DidNotReceive().SetSecretAsync(Delivery, Arg.Any<string>(), Token);
        await Assert.ThrowsAsync<Blocked>(() => broker.PrepareAsync(db, Candidate with { Workload = "other" }, true, Token));
        await Assert.ThrowsAsync<Blocked>(() => broker.PrepareAsync(db, Candidate, false, Token));
        await broker.RemoveAsync(Delivery, Token);
        Assert.False(version.Enabled);
        await worker.Received().UpdateSecretPropertiesAsync(version, Token);
        worker.GetPropertiesOfSecretVersionsAsync(Delivery, Token).Throws(new RequestFailedException(404, "gone"));
        await broker.RemoveAsync(Delivery, Token);
        await Assert.ThrowsAsync<InvalidOperationException>(() => broker.ReadAsync("../bad", Token));
    }

    [Fact]
    public async Task FreshVerificationReplacesMissingAndRotatedKeysButKeepsEffectiveDigestUntilActivation()
    {
        var database = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        await using var db = new NpgsqlConnection(database.DeployerConnectionString);
        await db.OpenAsync();
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var host = folder.CreateSubdirectory("host");
            folder.CreateSubdirectory("worker");
            var broker = new CredentialBroker(new ProductStores(folder.FullName, null, null));
            var first = await broker.PrepareAsync(db, Candidate, true, Token);
            var name = first.Keys.First();
            await using var cmd = new NpgsqlCommand("INSERT INTO identity_effective_credentials VALUES ($1,$2)", db);
            cmd.Parameters.AddWithValue(name);
            cmd.Parameters.AddWithValue(first[name]);
            await cmd.ExecuteNonQueryAsync();
            var path = Path.Combine(host.FullName, name);
            File.Delete(path);
            await Assert.ThrowsAsync<Blocked>(() => broker.PrepareAsync(db, Candidate, false, Token));
            var second = await broker.PrepareAsync(db, Candidate, true, Token);
            Assert.NotEqual(first[name], second[name]);
            File.Delete(path);
            await File.WriteAllTextAsync(path, new string('L', 64));
            await Assert.ThrowsAsync<Blocked>(() => broker.PrepareAsync(db, Candidate, false, Token));
            var rotated = await broker.PrepareAsync(db, Candidate, true, Token);
            Assert.Equal(CredentialBroker.Hash(new string('L', 64)), rotated[name]);
            Assert.Equal(second[Delivery], rotated[Delivery]);
            cmd.CommandText = "SELECT count(*) FROM identity_effective_credentials WHERE name=$1 AND digest=$2";
            Assert.Equal(1L, await cmd.ExecuteScalarAsync());
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Fact]
    public async Task DisabledLatestVersionIsReplacedWithoutReadingHistoricalKeysOrTreatingAccessDeniedAsRevocation()
    {
        var database = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        await using var db = new NpgsqlConnection(database.DeployerConnectionString);
        await db.OpenAsync();
        var host = Substitute.For<SecretClient>();
        var worker = Substitute.For<SecretClient>();
        var broker = CreateSut(host, worker);
        var disabled = new SecretProperties(Delivery) { Enabled = false };
        var page = Page<SecretProperties>.FromValues([disabled], null, Substitute.For<Response>());
        worker.GetPropertiesOfSecretVersionsAsync(Delivery, Token).Returns(AsyncPageable<SecretProperties>.FromPages([page]));
        host.GetSecretAsync(Arg.Any<string>(), null, Token).Throws(new RequestFailedException(404, "missing"));
        worker.GetSecretAsync(Delivery, null, Token).Throws(new RequestFailedException(403, "Forbidden"));
        await broker.PrepareAsync(db, Candidate, true, Token);
        await worker.Received(1).SetSecretAsync(Delivery, Arg.Any<string>(), Token);
        disabled.Enabled = true;
        await Assert.ThrowsAsync<RequestFailedException>(() => broker.PrepareAsync(db, Candidate, true, Token));
        await worker.Received(1).SetSecretAsync(Delivery, Arg.Any<string>(), Token);
    }

    [Fact]
    public void HostedBroker_RequiresDistinctVaults()
    {
        using var config = new ConfigurationManager
        {
            ["AZURE_CLIENT_ID"] = Guid.NewGuid().ToString(),
            ["Publishing:HostVault"] = "https://host.vault.azure.net",
            ["Publishing:WorkerVault"] = "https://host.vault.azure.net"
        };
        Assert.Throws<InvalidOperationException>(() => ProductStores.From(config));
        config["Publishing:WorkerVault"] = "https://worker.vault.azure.net";
        var stores = ProductStores.From(config);
        Assert.NotEqual(stores.Host!.VaultUri, stores.Worker!.VaultUri);
    }

    [Fact]
    public async Task Verification_DeniesMixedAnswersUnownedRoutesAndUnreachableEndpoints()
    {
        var job = new Job(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "publish", Guid.NewGuid(), 1);
        var info = new Attestation("workload", "team", "test", ["https://web.test"], "https://receiver.test",
            ["10.1.0.5"], ["192.0.2.1"], "proof", DateTimeOffset.UtcNow.AddDays(1), "pin");
        var request = new Authorized(job, Candidate, info, Candidate.Digest());
        using var config = new ConfigurationManager();
        var network = Substitute.For<IRegistrationNetworkTransport>();
        var checks = new PublicationChecks(config, network);
        await Assert.ThrowsAsync<Blocked>(() => checks.ProbeAsync(request with { Target = info with { PublicOrigins = [] } }, [], Token));
        network.ResolveAsync("web.test", Token).Returns([IPAddress.Parse("192.0.2.1"), IPAddress.Loopback]);
        await Assert.ThrowsAsync<Blocked>(() => checks.ProbeAsync(request, [], Token));
        await network.DidNotReceiveWithAnyArgs().ProbeAsync(default!, default!, Token);
        network.ResolveAsync("web.test", Token).Returns([IPAddress.Parse("192.0.2.1")]);
        network.ResolveAsync("receiver.test", Token).Returns([IPAddress.Parse("10.1.0.5")]);
        var changed = info with
        {
            PublicOrigins = ["https://web.test", "https://other.test"],
            PublicAddresses = ["192.0.2.1", "192.0.2.2"],
            OriginIps = ["192.0.2.2", "192.0.2.1"]
        };
        await Assert.ThrowsAsync<Blocked>(() => checks.ProbeAsync(request with { Target = changed }, [], Token));
        await network.DidNotReceiveWithAnyArgs().ProbeAsync(default!, default!, Token);
        await Assert.ThrowsAsync<Blocked>(() => checks.ProbeAsync(request, [], Token));
    }
}
