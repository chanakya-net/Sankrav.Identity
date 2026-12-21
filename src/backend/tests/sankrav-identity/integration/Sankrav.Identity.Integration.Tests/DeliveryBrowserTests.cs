using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class DeliveryBrowserTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory().FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Fact(Explicit = true)]
    public async Task ReviewAndConfirmIntervalsOnDisposableAdminWithTwoRunningWorkers()
    {
        var path = Path.Combine(_folder, "worker.json");
        var db = await fixture.CreateMigratedDatabaseAsync(workerSecretsPath: path);
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync(database: db);
        var frontend = Path.Combine(fixture.RepoRoot, "src/frontend/identity-admin");
        var assets = Path.Combine(frontend, "dist/browser");
        Assert.True(File.Exists(Path.Combine(assets, "index.html")), "Build the Admin web client first.");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        await using var admin = app.WithWebHostBuilder(builder => builder.UseWebRoot(assets));
        admin.UseKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(cert)));
        var server = admin.Services.GetRequiredService<IServer>();
        var address = Assert.Single(server.Features.Get<IServerAddressesFeature>()!.Addresses);
        await using var factory = new IdentityWorkerFactory(db.WorkerRuntimeConnectionString, path, db.LatestMigrationId);
        await using var workerA = factory.WithWebHostBuilder(builder => builder.UseSetting("CONTAINER_APP_REPLICA_NAME", "worker-a"));
        await using var workerB = factory.WithWebHostBuilder(builder => builder.UseSetting("CONTAINER_APP_REPLICA_NAME", "worker-b"));
        var first = workerA.Services.GetRequiredService<EventDeliveryWorkerService>();
        var second = workerB.Services.GetRequiredService<EventDeliveryWorkerService>();
        await RunBrowserAsync(app, frontend, address);
        Assert.Equal(4, first.SettingVersion);
        Assert.Equal(4, second.SettingVersion);
    }

    private static async Task RunBrowserAsync(OperatorAdminTests.OperatorHost app, string frontend, string address)
    {
        using var browser = Process.Start(new ProcessStartInfo("node", "tests/event-delivery.mjs")
        {
            WorkingDirectory = frontend,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        })!;
        using var timer = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            await browser.StandardInput.WriteLineAsync(address);
            while (await browser.StandardOutput.ReadLineAsync(timer.Token) is { } prompt)
            {
                Assert.Equal("factor", prompt);
                await app.SqlAsync("UPDATE admin.last_factor SET step=step-1 WHERE operator_name='operator'");
                await browser.StandardInput.WriteLineAsync(JsonSerializer.Serialize(app.Credentials()));
            }

            await browser.WaitForExitAsync(timer.Token);
            Assert.Equal(0, browser.ExitCode);
        }
        finally
        {
            if (!browser.HasExited)
            {
                browser.Kill(entireProcessTree: true);
            }
        }
    }
}
