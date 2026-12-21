using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using System.Net;
using Sankrav.Identity.Infrastructure.Persistence;
using System.Text;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Integration.Tests.LegacyVerifier;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ManagedRegistrationWorkflowTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task LegacyCommandsCannotPublishEvenWithValidVerificationEvidence()
    {
        await using var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await using var connection = new NpgsqlConnection(host.Owner);
        await connection.OpenAsync();
        var oldConnection = Environment.GetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION");
        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", host.Owner);
        try
        {
            Assert.Equal(2, await Migrations.Program.Main(["adopt-client", "stub-web"]));
            var id = Guid.NewGuid();
            var digest = await SeedApprovedDraftAsync(connection, id);
            await VerifyWithSyntheticTransportAsync(host.Owner, id);
            await RejectUnreviewedManifestAsync(id);
            Assert.Equal(2, await Migrations.Program.Main(["publish-client-draft", id.ToString("D"), digest]));
            Assert.Equal(2, await Migrations.Program.Main(["set-client-disabled", "stub-web", "false", "--reason", "override"]));
            Assert.Equal(2, await Migrations.Program.Main(["activate-client-revision", "stub-web", "2", "synthetic-test"]));
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                SELECT active_revision=0 AND management_authority='seed'
                FROM identity_client_registrations WHERE client_id='stub-web'
                """;
            Assert.True((bool)(await cmd.ExecuteScalarAsync())!);
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", oldConnection);
        }
    }

    private static async Task VerifyWithSyntheticTransportAsync(string connection, Guid draftId)
    {
        var temporary = Directory.CreateTempSubdirectory();
        var names = new[] { "IDENTITY_HOST_SECRETS_PATH", "IDENTITY_WORKER_SECRETS_PATH",
            "IDENTITY_REGISTRATION_HOST_VAULT_URI", "IDENTITY_REGISTRATION_WORKER_VAULT_URI" };
        var prior = names.Select(Environment.GetEnvironmentVariable).ToArray();
        try
        {
            var hostPath = Path.Combine(temporary.FullName, "host.json");
            var workerPath = Path.Combine(temporary.FullName, "worker.json");
            var manifestPath = Path.Combine(temporary.FullName, "manifest.json");
            Environment.SetEnvironmentVariable(names[0], hostPath);
            Environment.SetEnvironmentVariable(names[1], workerPath);
            Environment.SetEnvironmentVariable(names[2], null);
            Environment.SetEnvironmentVariable(names[3], null);
            var host = new Dictionary<string, string>
            {
                ["identity--code-redemption--stub-web"] = new string('a', 64),
                ["identity--status-query--stub"] = new string('b', 64),
                ["identity--product-signal--stub"] = new string('c', 64),
            };
            var worker = new Dictionary<string, string> { ["identity--event-delivery--stub"] = new string('d', 64) };
            await File.WriteAllTextAsync(hostPath, JsonSerializer.Serialize(host));
            await File.WriteAllTextAsync(workerPath, JsonSerializer.Serialize(worker));
            var manifest = new RegistrationVerificationManifest("stub", "local", "identity-platform",
                ["https://stub.sankrav.test/signin-callback", "https://stub.sankrav.test/signout-callback",
                    "https://stub.sankrav.test/internal/identity/backchannel-logout", "https://stub.sankrav.test/internal/identity/events"],
                ["192.0.2.1"], ["stub-web"]);
            await File.WriteAllTextAsync(manifestPath, JsonSerializer.Serialize(manifest));
            var options = new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(connection).Options;
            await using var context = new IdentityDbContext(options);
            var network = new RegistrationVerificationTests.TestNetwork([IPAddress.Parse("192.0.2.1")], true);
            Assert.Equal(0, await RegistrationVerifier.VerifyAsync(
                context, ["verify-client-draft", draftId.ToString("D"), manifestPath, "synthetic-test"], network));
            Assert.Equal(4, network.Probes);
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

    private static async Task RejectUnreviewedManifestAsync(Guid id)
    {
        var path = Path.Combine(Path.GetTempPath(), $"registration-manifest-{Guid.NewGuid():N}.json");
        try
        {
            var manifest = new RegistrationVerificationManifest(
                "stub", "local", "wrong-owner", ["https://stub.sankrav.test/signin-callback"], ["192.0.2.1"], ["stub-web"]);
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(manifest));
            Assert.Equal(2, await Migrations.Program.Main(["verify-client-draft", id.ToString("D"), path, "test-evidence"]));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static async Task<string> SeedApprovedDraftAsync(NpgsqlConnection connection, Guid id)
    {
        var candidate = new ClientRegistrationSpec(
            "10000000-0000-0000-0000-000000000001", "stub-web", "stub", "web", "local", "confidential", "Reviewed Stub",
            ["https://stub.sankrav.test/signin-callback"], ["https://stub.sankrav.test/signout-callback"],
            "https://stub.sankrav.test/internal/identity/backchannel-logout", "https://stub.sankrav.test/internal/identity/events",
            ["openid", "profile"], ["stub-web"], "identity-platform", true, "test");
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
              VALUES(gen_random_uuid(),'reviewer',gen_random_uuid(),'active',ARRAY['applications.approve'],ARRAY['*'])
              ON CONFLICT (name) DO NOTHING
            """;
        await cmd.ExecuteNonQueryAsync();
        cmd.CommandText = """
            INSERT INTO public.identity_registration_drafts
              (id,client_id,product,base_revision,candidate,proposer,proposer_version,reason,recorded_at,
               approver,approver_version,approved_at)
            SELECT $1,'stub-web','stub',1,$2,p.id,p.version,'test reason',now(),a.id,a.version,now()
              FROM admin.operator_account p CROSS JOIN admin.operator_account a
              WHERE p.name='operator' AND a.name='reviewer'
            RETURNING candidate::text
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Jsonb, JsonSerializer.Serialize(candidate));
        var json = (string)(await cmd.ExecuteScalarAsync())!;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
    }
}
