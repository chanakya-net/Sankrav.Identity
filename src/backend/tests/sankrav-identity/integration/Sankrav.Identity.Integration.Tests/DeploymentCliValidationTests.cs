using Microsoft.EntityFrameworkCore;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Migrations;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class DeploymentCliValidationTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task CliRejectsMalformedManagementInputAndAbsentRecoveryEvidence()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        var variables = new[] { "IDENTITY_MIGRATIONS_CONNECTION", "IDENTITY_MFA_RECOVERY_EVIDENCE_REF" };
        var prior = variables.Select(Environment.GetEnvironmentVariable).ToArray();
        try
        {
            Environment.SetEnvironmentVariable(variables[0], db.DeployerConnectionString);
            Environment.SetEnvironmentVariable(variables[1], null);
            foreach (var args in new[]
            {
                new[] { "replay-events" },
                new[] { "replay-events", "--product", "retail", "--from-position", "5", "--to-position", "2" },
                new[] { "set-delivery-control" },
                new[] { "set-delivery-control", "product_events", "retail", "false" },
                new[] { "set-switch", "mfa_customer_mandatory", "true", "--reason", "Pending readiness" },
                new[] { "register-next-key" },
                new[] { "promote-key" },
                new[] { "retire-key" },
                new[] { "deny-key" },
                new[] { "verify-client-draft" },
                new[] { "publish-client-draft" },
                new[] { "activate-client-revision" },
                new[] { "adopt-client" },
            })
            {
                Assert.Equal(2, await Migrations.Program.Main(args));
            }
            Assert.Equal(1, await Migrations.Program.Main(
                ["set-delivery-control", "product_events", "unknown-product", "false", "--reason", "Test invalid"]));
            Assert.Equal(1, await Migrations.Program.Main(
                ["set-delivery-control", "client_logout", "unknown-client", "false", "--reason", "Test invalid"]));
            Assert.Equal(1, await Migrations.Program.Main(
                ["replay-events", "--product", "unknown-product", "--from-position", "1", "--to-position", "5"]));
            Assert.Equal(2, await Migrations.Program.Main(["adopt-client", "missing"]));
            Assert.Equal(2, await Migrations.Program.Main(["activate-client-revision", "missing", "2", "test evidence"]));
        }
        finally
        {
            for (var i = 0; i < variables.Length; i++)
            {
                Environment.SetEnvironmentVariable(variables[i], prior[i]);
            }
        }
    }

    [Fact]
    public async Task GrantScriptRejectsNonTransactionalSqlAndBootstrapRequiresSecretCustody()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: false);
        var options = new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(db.DeployerConnectionString).Options;
        await using var context = new IdentityDbContext(options);
        var path = Path.Combine(Path.GetTempPath(), $"invalid-grants-{Guid.NewGuid():N}.sql");
        var variables = new[] { "IDENTITY_DEPLOYER_PASSWORD", "SecretStore__KeyVaultUri" };
        var prior = variables.Select(Environment.GetEnvironmentVariable).ToArray();
        try
        {
            await File.WriteAllTextAsync(path, "SELECT 1;");
            await Assert.ThrowsAsync<InvalidOperationException>(() => DatabaseOperations.ApplyGrantsAsync(context, path));
            Environment.SetEnvironmentVariable(variables[0], null);
            Environment.SetEnvironmentVariable(variables[1], null);
            await Assert.ThrowsAsync<InvalidOperationException>(() => DatabaseOperations.BootstrapRolesAsync(context));
        }
        finally
        {
            File.Delete(path);
            for (var i = 0; i < variables.Length; i++)
            {
                Environment.SetEnvironmentVariable(variables[i], prior[i]);
            }
        }
    }
}
