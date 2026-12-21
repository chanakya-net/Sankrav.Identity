using Sankrav.Identity.Application.Publishing;
using System.Text.Json;
using System.Net;
using System.Net.Sockets;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Integration.Tests.LegacyVerifier;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class RegistrationVerificationTests
{
    private static readonly string[] Destinations =
    [
        "https://product.test/login",
        "https://product.test/logout",
        "https://product.test/backchannel",
        "https://product.test/events",
    ];

    private static ClientRegistration CreateClient(string environment = "local") => ClientRegistration.Create(
        new ClientRegistrationSpec("application", "product-web", "product", "web", environment, "confidential", "Product",
            [Destinations[0]], [Destinations[1]], Destinations[2], Destinations[3], ["openid"], ["product-web"],
            "reviewed-owner", true, "reviewer"), TimeProvider.System.GetUtcNow()).Value;

    private static RegistrationVerificationManifest Manifest() =>
        new("product", "local", "reviewed-owner", Destinations, ["192.0.2.1"], ["product-web"]);

    [Fact]
    public async Task DestinationVerifierFailsBeforeNetworkOnUnreviewedScopeAndUnsafeAddresses()
    {
        var client = CreateClient();
        Assert.True(RegistrationProbe.IsApproved(client, Manifest()));
        Assert.False(RegistrationProbe.IsApproved(client, Manifest() with { Environment = "production" }));
        Assert.False(RegistrationProbe.IsApproved(client, Manifest() with { Owner = "different" }));
        Assert.False(RegistrationProbe.IsApproved(client, Manifest() with { Destinations = [Destinations[0]] }));
        Assert.False(RegistrationProbe.IsApproved(client, Manifest() with { CodeReferences = ["other-product"] }));
        var network = new TestNetwork([IPAddress.Parse("192.0.2.1")], true);
        foreach (var bad in new[] { "127.0.0.1", "169.254.169.254", "::1", "fe80::1", "224.0.0.1", "0.0.0.0" })
        {
            Assert.False(await RegistrationProbe.VerifyAsync(client, Manifest() with { ApprovedAddresses = [bad] }, network, default));
        }
        Assert.Equal(0, network.Resolutions);
        Assert.True(await RegistrationProbe.VerifyAsync(client, Manifest(), network, default));
        Assert.Equal(4, network.Probes);
        var changedDns = new TestNetwork([IPAddress.Parse("192.0.2.2")], true);
        Assert.False(await RegistrationProbe.VerifyAsync(client, Manifest(), changedDns, default));
        Assert.Equal(0, changedDns.Probes);
        var unavailable = new TestNetwork([IPAddress.Parse("192.0.2.1")], false);
        Assert.False(await RegistrationProbe.VerifyAsync(client, Manifest(), unavailable, default));
        Assert.Equal(1, unavailable.Probes);
    }

    [Fact]
    public void AdminValidationRequiresExactApprovedDestinations()
    {
        var target = new Destination("server", "team", ["https://product.test"], "https://receiver.test", Guid.NewGuid(),
            "proof", DateTimeOffset.UtcNow.AddHours(1));
        var fields = new SetupFields
        {
            DisplayName = "Product",
            Product = "product",
            ClientId = "product-web",
            Workload = target.Workload,
            PublicOrigin = target.Origins[0],
            Receiver = target.Receiver
        };
        Assert.Null(RegistrationDestinations.Validate(fields, target));
        Assert.Equal("workload", RegistrationDestinations.Validate(fields, null));
        Assert.Equal("receiver", RegistrationDestinations.Validate(fields with { Receiver = "https://product.test" }, target));
        Assert.Equal("logoutPath", RegistrationDestinations.Validate(fields with { LogoutPath = "//elsewhere" }, target));
        Assert.Equal("callbackPath", RegistrationDestinations.Validate(fields with { CallbackPath = "/../elsewhere" }, target));
        Assert.False(RegistrationDestinations.Safe(fields with { CallbackPath = "/callback?secret=value" }));
        Assert.False(RegistrationDestinations.Safe(fields with { InvitationDays = 31 }));
        Assert.Equal("extra", RegistrationDestinations.Validate(fields with { ExtraCallbacks = ["https://unsafe.test/path"] }, target));
        Assert.Null(RegistrationDestinations.Validate(fields with { ExtraCallbacks = ["https://product.test/custom"] }, target));
    }

    [Fact]
    public async Task CredentialReadinessRequiresIndependentlyCustodiedPurposeValues()
    {
        var temporary = Directory.CreateTempSubdirectory();
        var names = new[] { "IDENTITY_HOST_SECRETS_PATH", "IDENTITY_WORKER_SECRETS_PATH",
            "IDENTITY_REGISTRATION_HOST_VAULT_URI", "IDENTITY_REGISTRATION_WORKER_VAULT_URI" };
        var prior = names.Select(Environment.GetEnvironmentVariable).ToArray();
        try
        {
            var hostPath = Path.Combine(temporary.FullName, "host.json");
            var workerPath = Path.Combine(temporary.FullName, "worker.json");
            Environment.SetEnvironmentVariable(names[0], hostPath);
            Environment.SetEnvironmentVariable(names[1], workerPath);
            Environment.SetEnvironmentVariable(names[2], null);
            Environment.SetEnvironmentVariable(names[3], null);
            var host = new Dictionary<string, string>
            {
                ["identity--code-redemption--product-web"] = new string('a', 64),
                ["identity--status-query--product"] = new string('b', 64),
                ["identity--product-signal--product"] = new string('c', 64),
            };
            var worker = new Dictionary<string, string> { ["identity--event-delivery--product"] = new string('d', 64) };
            await File.WriteAllTextAsync(hostPath, JsonSerializer.Serialize(host));
            await File.WriteAllTextAsync(workerPath, JsonSerializer.Serialize(worker));
            Assert.True(await RegistrationCredentialReadiness.CheckAsync(CreateClient(), default));
            Assert.False(await RegistrationCredentialReadiness.CheckAsync(CreateClient("production"), default));
            worker["identity--event-delivery--product"] = host["identity--status-query--product"];
            await File.WriteAllTextAsync(workerPath, JsonSerializer.Serialize(worker));
            Assert.False(await RegistrationCredentialReadiness.CheckAsync(CreateClient(), default));
            File.Delete(workerPath);
            Assert.False(await RegistrationCredentialReadiness.CheckAsync(CreateClient(), default));
        }
        finally
        {
            for (var i = 0; i < names.Length; i++)
            {
                Environment.SetEnvironmentVariable(names[i], prior[i]);
            }
            temporary.Delete(recursive: true);
        }
    }
    [Fact]
    public async Task NetworkTransportPinsConnectionAndRejectsInvalidTlsWithoutExternalNetwork()
    {
        var transport = new RegistrationNetworkTransport();
        var addresses = await transport.ResolveAsync("localhost", default);
        Assert.Contains(addresses, IPAddress.IsLoopback);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var uri = new Uri($"https://fixture.invalid:{port}/callback");
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        // The lower-level transport is tested directly against a pinned local socket;
        // the verifier itself refuses loopback before invoking this production transport.
        var probe = transport.ProbeAsync(uri, IPAddress.Loopback, budget.Token);
        using (var accepted = await listener.AcceptTcpClientAsync(budget.Token))
        {
            accepted.Client.Shutdown(SocketShutdown.Both);
        }
        await Assert.ThrowsAsync<HttpRequestException>(() => probe);
        listener.Stop();
        await Assert.ThrowsAsync<HttpRequestException>(
            () => transport.ProbeAsync(uri, IPAddress.Loopback, budget.Token));
    }

    internal sealed class TestNetwork(IPAddress[] addresses, bool reachable) : IRegistrationNetworkTransport
    {
        internal int Resolutions { get; private set; }
        internal int Probes { get; private set; }
        public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct)
        {
            Resolutions++;
            return Task.FromResult(addresses);
        }
        public Task<bool> ProbeAsync(Uri uri, IPAddress address, CancellationToken ct)
        {
            Probes++;
            return Task.FromResult(reachable);
        }
    }
}
