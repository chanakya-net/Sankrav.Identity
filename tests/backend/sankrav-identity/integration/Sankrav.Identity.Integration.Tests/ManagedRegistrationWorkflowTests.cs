using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using System.Net;
using Sankrav.Identity.Infrastructure.Persistence;
using System.Text;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class ManagedRegistrationWorkflowTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task AdoptPublishAndActivateRequireReviewedEvidenceAndPreserveAdmissionHold()
    {
        await using var host = await new OperatorAdminTests(fixture).CreateSutAsync();
        await using var connection = new NpgsqlConnection(host.Owner);
        await connection.OpenAsync();
        var oldConnection = Environment.GetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION");
        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", host.Owner);
        try
        {
            Assert.Equal(0, await Migrations.Program.Main(["adopt-client", "stub-web"]));
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                UPDATE public.identity_client_registrations SET admission_held=true
                WHERE client_id='stub-web' AND management_authority='managed' AND active_revision=1
                """;
            Assert.Equal(1, await cmd.ExecuteNonQueryAsync());
            var id = Guid.NewGuid();
            var digest = await SeedApprovedDraftAsync(connection, id);
            Assert.Equal(1, await Migrations.Program.Main(["publish-client-draft", id.ToString("D"), digest]));
            await VerifyWithSyntheticTransportAsync(host.Owner, id);
            await RejectUnreviewedManifestAsync(id);
            Assert.Equal(1, await Migrations.Program.Main(["publish-client-draft", id.ToString("D"), digest]));
            await VerifyWithSyntheticTransportAsync(host.Owner, id);
            await host.SqlAsync("UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='reviewer'");
            Assert.Equal(1, await Migrations.Program.Main(["publish-client-draft", id.ToString("D"), digest]));
            // A new immutable draft binds the replacement approval to the current operator version.
            var replacement = Guid.NewGuid();
            var replacementDigest = await SeedApprovedDraftAsync(connection, replacement);
            await VerifyWithSyntheticTransportAsync(host.Owner, replacement);
            Assert.Equal(0, await Migrations.Program.Main(["publish-client-draft", replacement.ToString("D"), replacementDigest]));
            cmd.CommandText = """
                SELECT disabled AND service_retained_during_publication FROM identity_client_registrations WHERE client_id='stub-web'
                """;
            Assert.True((bool)(await cmd.ExecuteScalarAsync())!);
            Assert.Equal(1, await Migrations.Program.Main(["set-client-disabled", "stub-web", "false", "--reason", "not ready"]));
            Assert.Equal(0, await Migrations.Program.Main(["set-client-disabled", "stub-web", "true", "--reason", "explicit shutdown"]));
            Assert.False((bool)(await cmd.ExecuteScalarAsync())!);
            Assert.Equal(0, await Migrations.Program.Main(["activate-client-revision", "stub-web", "2", "synthetic-test"]));

            cmd.CommandText = """
                SELECT r.display_name,r.disabled,r.admission_held,r.active_revision,a."DisplayName"
                FROM public.identity_client_registrations r
                JOIN public."OpenIddictApplications" a ON a."Id"=r.application_id
                WHERE r.client_id='stub-web'
                """;
            await using var reader = await cmd.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal("Reviewed Stub", reader.GetString(0));
            Assert.False(reader.GetBoolean(1));
            Assert.True(reader.GetBoolean(2));
            Assert.Equal(2L, reader.GetInt64(3));
            Assert.Equal("Reviewed Stub", reader.GetString(4));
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
            var manifest = new Migrations.RegistrationVerificationManifest("stub", "local", "identity-platform",
                ["https://stub.sankrav.test/signin-callback", "https://stub.sankrav.test/signout-callback",
                    "https://stub.sankrav.test/internal/identity/backchannel-logout", "https://stub.sankrav.test/internal/identity/events"],
                ["192.0.2.1"], ["stub-web"]);
            await File.WriteAllTextAsync(manifestPath, JsonSerializer.Serialize(manifest));
            var options = new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(connection).Options;
            await using var context = new IdentityDbContext(options);
            var network = new RegistrationVerificationTests.TestNetwork([IPAddress.Parse("192.0.2.1")], true);
            Assert.Equal(0, await Migrations.RegistrationVerifier.VerifyAsync(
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
            var manifest = new Migrations.RegistrationVerificationManifest(
                "stub", "local", "wrong-owner", ["https://stub.sankrav.test/signin-callback"], ["192.0.2.1"], ["stub-web"]);
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(manifest));
            Assert.Equal(1, await Migrations.Program.Main(["verify-client-draft", id.ToString("D"), path, "test-evidence"]));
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
