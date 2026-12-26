using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class LogoutNavigationTests(SharedPostgresFixture fixture)
{
    [Fact(Explicit = true)]
    public async Task CrossSiteNavigationRequiresConfirmation()
    {
        using var folder = new TemporaryDirectory();
        var path = Path.Combine(folder.Path, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: path);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, path, db.LatestMigrationId, new QueryCountInterceptor());
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        host.UseKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(cert)));
        await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(
            host, db.HostRuntimeConnectionString, "browser@sankrav.test", "Browser Test");
        var server = host.Services.GetRequiredService<IServer>();
        var address = Assert.Single(server.Features.Get<IServerAddressesFeature>()!.Addresses);
        using var browser = Process.Start(new ProcessStartInfo("node", "tests/logout-navigation.mjs")
        {
            WorkingDirectory = Path.Combine(fixture.RepoRoot, "src/frontend/identity-admin"),
            UseShellExecute = false,
            RedirectStandardInput = true,
        })!;
        await browser.StandardInput.WriteLineAsync(address);
        browser.StandardInput.Close();
        await browser.WaitForExitAsync();
        Assert.Equal(0, browser.ExitCode);
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        internal string Path { get; } = Directory.CreateTempSubdirectory().FullName;

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
