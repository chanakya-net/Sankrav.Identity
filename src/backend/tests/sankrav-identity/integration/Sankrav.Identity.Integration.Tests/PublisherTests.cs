using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Publisher;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PublisherTests(SharedPostgresFixture fixture)
{
    internal const string Issuer = "https://issuer.sankrav.test";
    internal const string Certificate = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    internal const string OtherCertificate = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    internal static readonly CancellationToken Token = CancellationToken.None;

    [Fact]
    public async Task IndependentRelease_RequiresReadersAndTestSignIn_AndKeepsSiblingsLive()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        using var app = host.WithWebHostBuilder(builder => builder.UseSetting("IdentityPlatform:IssuerUri", Issuer));
        var options = new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost/admin/v1/") };
        using var proposer = app.CreateClient(options);
        using var reviewer = app.CreateClient(options);
        await host.SqlAsync("""
            UPDATE admin.operator_account SET grants=grants||ARRAY['applications.publish'];
            """);
        await RegistryAdminPolicyTests.LoginAsync(proposer, host.Credentials());
        await RegistryAdminPolicyTests.LoginAsync(reviewer, host.Credentials() with { Name = "reviewer" });
        var index = await proposer.GetFromJsonAsync<JsonElement>("application-setups");
        var environment = index.GetProperty("environment").GetString()!;
        var policy = Guid.NewGuid();
        await host.SqlAsync($"""
            INSERT INTO identity_workload_directory VALUES ('product-workload','team','{environment}',
              ARRAY['https://product.sankrav.test'],'https://private.sankrav.test',ARRAY['10.1.0.5'],ARRAY['192.0.2.1'],
              '{policy:D}','proof',now()+interval '1 day','{Certificate}');
            UPDATE identity_workload_directory SET public_origins=ARRAY['https://product.sankrav.test','https://other.sankrav.test'],
                public_addresses=ARRAY['192.0.2.1','192.0.2.2'],origin_ips=ARRAY['192.0.2.1','192.0.2.2']
                WHERE workload='product-workload';
            INSERT INTO identity_registry_observations VALUES ('host','h',0,now()), ('worker','w',0,now());
            """);
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var config = Configuration(folder, environment);
            await using var source = await CreateSutAsync(host.Owner);
            var harness = new PublicationHarness(host, reviewer, config, source);
            var first = await SubmitAsync(proposer, "one", true, policy);
            await harness.PublishAsync(first);
            Assert.False(ReleaseQueue.Transition("publish", "published"));
            Assert.False(ReleaseQueue.Transition("verify", "submitted"));
            Assert.False(ReleaseQueue.Transition("activate", "verified"));
            var second = await SubmitAsync(proposer, "two", false, policy);
            await harness.PublishAsync(second, alreadyChecked: true);
            await using var active = source.CreateCommand("""
                SELECT count(*) FROM identity_client_registrations
                WHERE product='new-product' AND event_endpoint_uri='https://private.sankrav.test/new-events'
                """);
            Assert.Equal(2L, await active.ExecuteScalarAsync());
            await using var count = source.CreateCommand("""
                SELECT count(*) FROM identity_client_registrations WHERE product='new-product' AND NOT disabled
                """);
            Assert.Equal(2L, await count.ExecuteScalarAsync());
            count.CommandText = "SELECT count(DISTINCT digest) FROM identity_effective_credentials";
            Assert.Equal(7L, await count.ExecuteScalarAsync());
            var third = await SubmitAsync(proposer, "three", false, policy);
            await harness.RejectRevokedPublisherAsync(third);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Fact]
    public async Task PrivatePublisher_RequiresCertificateAndIndependentInventory_AndReconcilesAbandonedKeys()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        await using var source = await CreateSutAsync(host.Owner);
        var folder = Directory.CreateTempSubdirectory();
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=inventory", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        try
        {
            const string abandoned = "identity--product-invitation--cancelled";
            var config = Configuration(folder, "local");
            var path = Path.Combine(folder.FullName, "host", abandoned);
            await File.WriteAllTextAsync(path, "never-shared");
            await host.SqlAsync($"""
                INSERT INTO identity_provisioning(name,workload,recorded_at) VALUES ('{abandoned}','stale',now()-interval '1 day');
                """);
            await VerifyEndpointsAsync(host, cert, config);
            await CheckInventoryAuthorityAsync(source, config);
            await CheckRetirementAsync(host, source, config);
            await CheckShutdownEndsWaitAsync(source);
            using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            while (File.Exists(path))
            {
                await Task.Delay(50, wait.Token);
            }
        }
        finally
        {
            folder.Delete(true);
        }
    }

    private static async Task VerifyEndpointsAsync(
        OperatorAdminTests.OperatorHost host, X509Certificate2 cert, IConfiguration config)
    {
        await using var factory = new WebApplicationFactory<PublishingService>();
        await using var app = factory.WithWebHostBuilder(builder =>
        {
            foreach (var pair in config.AsEnumerable().Where(p => p.Value != null))
            {
                builder.UseSetting(pair.Key, pair.Value);
            }
            var cs = new NpgsqlConnectionStringBuilder(host.Owner)
            {
                Username = "identity_publisher",
                Password = "publisher-test-only"
            };
            builder.UseSetting("ConnectionStrings:Publisher", cs.ConnectionString);
            builder.UseSetting("Publishing:DirectoryCertificate", cert.GetCertHashString(HashAlgorithmName.SHA256));
        });
        using var client = app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/ready")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/binding")).StatusCode);
        var response = await app.Server.SendAsync(http =>
        {
            http.Request.Scheme = "https";
            http.Request.Path = "/binding";
            http.Connection.ClientCertificate = cert;
        });
        Assert.Equal(204, response.Response.StatusCode);
        Assert.Equal("no-store", response.Response.Headers.CacheControl);
    }

    private static async Task CheckRetirementAsync(
        OperatorAdminTests.OperatorHost host, NpgsqlDataSource source, IConfiguration config)
    {
        var http = new DefaultHttpContext();
        var departure = new Departure("worker", "old-worker", "deployment-handoff");
        async Task<int?> Status(Departure request)
        {
            var response = await ReplicaRetirement.RetireAsync(http, request, source, config);
            return Assert.IsType<IStatusCodeHttpResult>(response, exactMatch: false).StatusCode;
        }

        Assert.Equal(401, await Status(departure));
        http.Items["fingerprint"] = "directory";
        Assert.Equal(400, await Status(departure with { Evidence = "private@example.com" }));
        await host.SqlAsync("""
            INSERT INTO identity_registry_observations VALUES ('worker','old-worker',0,now()-interval '1 hour');
            INSERT INTO identity_delivery_observation VALUES ('old-worker',1,now());
            """);
        Assert.Equal(409, await Status(departure));
        await host.SqlAsync("UPDATE identity_delivery_observation SET observed_at=now()-interval '1 hour'");
        Assert.Equal(204, await Status(departure));
        Assert.Equal(409, await Status(departure));
    }

    private static async Task CheckShutdownEndsWaitAsync(NpgsqlDataSource source)
    {
        var changes = new BindingChanges();
        var http = new DefaultHttpContext();
        http.Items["fingerprint"] = "unbound";
        http.Request.Headers["Prefer"] = "wait=60";
        var waiting = Bindings.GetAsync(http, source, changes);
        await Task.Delay(200);
        Assert.False(waiting.IsCompleted);
        changes.Close();
        Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.NoContent>(await waiting.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    private static async Task CheckInventoryAuthorityAsync(NpgsqlDataSource source, IConfiguration config)
    {
        var data = new Attestation("lab-workload", "team", "local", ["https://product.sankrav.test"],
            "https://private.sankrav.test", ["10.1.0.5"], ["192.0.2.1"], "proof", DateTimeOffset.UtcNow.AddDays(1), Certificate);
        var http = new DefaultHttpContext();
        Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>(
            await WorkloadTrust.EnrollAsync(http, data, source, config));
        config["Publishing:DirectoryCertificate"] = "directory";
        http.Items["fingerprint"] = "directory";
        Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.BadRequest>(
            await WorkloadTrust.EnrollAsync(http, data with { ApprovedAddresses = ["127.0.0.1"] }, source, config));
        var first = await WorkloadTrust.EnrollAsync(http, data, source, config);
        Assert.Equal(200, Assert.IsType<IStatusCodeHttpResult>(first, exactMatch: false).StatusCode);
        var altered = await WorkloadTrust.EnrollAsync(http, data with { Owner = "new team" }, source, config);
        Assert.Equal(409, Assert.IsType<IStatusCodeHttpResult>(altered, exactMatch: false).StatusCode);
        Assert.False(WorkloadTrust.Valid(data with { PublicOrigins = ["https://malicious.test"] }, config));
        Assert.False(WorkloadTrust.Valid(data with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-5) }, config));
    }

    internal async Task<NpgsqlDataSource> CreateSutAsync(string owner)
    {
        var cs = new NpgsqlConnectionStringBuilder(fixture.AdminConnectionString)
        {
            Database = new NpgsqlConnectionStringBuilder(owner).Database
        };
        await using var conn = new NpgsqlConnection(cs.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            DO $$ BEGIN
              IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='identity_publisher') THEN
                CREATE ROLE identity_publisher LOGIN PASSWORD 'publisher-test-only';
              END IF;
            END $$;
            SET ROLE identity_deployer;
            """ + await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "scripts/db/publisher-grants.sql"));
        cmd.CommandText += "\n" + await File.ReadAllTextAsync(Path.Combine(fixture.RepoRoot, "scripts/db/server-changes.sql"));
        await cmd.ExecuteNonQueryAsync();
        cs.Username = "identity_publisher";
        cs.Password = "publisher-test-only";
        return NpgsqlDataSource.Create(cs.ConnectionString);
    }

    internal static IConfiguration Configuration(DirectoryInfo folder, string environment)
    {
        folder.CreateSubdirectory("host");
        folder.CreateSubdirectory("worker");
        return new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Publishing:Environment"] = environment,
            ["Publishing:Store"] = folder.FullName,
            ["Publishing:Enabled"] = "true",
            ["Publishing:Zone"] = "sankrav.test",
            ["Publishing:ReceiverNetwork"] = "10.1.0.0/24",
            ["Publishing:PublicNetwork"] = "192.0.2.0/24",
            ["IdentityPlatform:IssuerUri"] = Issuer
        }).Build();
    }

    private static async Task<Guid> SubmitAsync(HttpClient client, string name, bool first, Guid policy)
    {
        var start = new StartSetup(Guid.NewGuid(), first, first ? "" : "new-product", "", null);
        var url = $"application-setups/{start.OperationId:D}";
        (await client.PostAsJsonAsync("application-setups", start)).EnsureSuccessStatusCode();
        var fields = new SetupFields
        {
            Workload = "product-workload",
            Product = "new-product",
            DisplayName = "Product",
            ClientId = "new-" + name,
            PublicOrigin = "https://product.sankrav.test",
            Receiver = "https://private.sankrav.test",
            EventPath = first ? "/events" : "/new-events",
            Invitations = true,
            InvitationDays = 5,
            BoundEnrollment = true,
            SignInAfterSetup = true,
            EventConfirmation = true
        };
        (await client.PatchAsJsonAsync(url, new SaveSetup(Guid.NewGuid(), 1, 6, fields))).EnsureSuccessStatusCode();
        var submit = new SubmitSetup(Guid.NewGuid(), 2, policy, "Reviewed destinations");
        (await client.PostAsJsonAsync(url + "/submit", submit)).EnsureSuccessStatusCode();
        return submit.OperationId;
    }

    internal sealed class Network : IRegistrationNetworkTransport
    {
        public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct) =>
            Task.FromResult(new[] { IPAddress.Parse(host == "private.sankrav.test" ? "10.1.0.5" : "192.0.2.1") });
        public Task<bool> ProbeAsync(Uri uri, IPAddress address, CancellationToken ct) => Task.FromResult(true);
    }
}
