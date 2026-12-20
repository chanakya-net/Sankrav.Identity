using System.Net;
using Npgsql;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class CommandMonitorTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task CommandMonitor_CountsScopedAndHttpCommandsWhileIgnoringBackgroundCommands()
    {
        var secretsPath = Path.Combine(_tempDir, $"cm-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString,
            secretsPath,
            db.LatestMigrationId,
            new QueryCountInterceptor());
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);

        using var monitor = new CommandMonitor();

        // 1. Direct Npgsql command on the test's async flow is counted.
        await using (var conn = new NpgsqlConnection(db.HostRuntimeConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand("SELECT 1", conn);
            _ = await cmd.ExecuteScalarAsync();
        }

        monitor.Expect(1);

        // 2. Background Npgsql commands executing outside the test's async flow (like hosted services) are ignored.
        Task backgroundQuery;
        using (ExecutionContext.SuppressFlow())
        {
            backgroundQuery = Task.Run(async () =>
            {
                await using var bgConn = new NpgsqlConnection(db.HostRuntimeConnectionString);
                await bgConn.OpenAsync();
                await using var bgCmd = new NpgsqlCommand("SELECT 2", bgConn);
                _ = await bgCmd.ExecuteScalarAsync();
            });
        }

        await backgroundQuery;
        monitor.Expect(0);

        // 3. HTTP requests through TestServer that query Postgres are counted.
        var readinessResponse = await browser.GetAsync("/health/ready");
        Assert.Equal(HttpStatusCode.OK, readinessResponse.StatusCode);
        var httpQueries = monitor.TakeWithSql();
        Assert.NotEmpty(httpQueries);
        QueryBudgets.AssertWithinBudget("CommandMonitorHttpReadiness", httpQueries.Length, QueryBudgets.ReadinessUncached);
    }
}
