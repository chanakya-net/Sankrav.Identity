using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class OperatorEnrollmentBrowserTests(SharedPostgresFixture fixture)
{
    [Fact(Explicit = true)]
    public async Task RecipientCanEnrollFromTwoPrivateCodesWithoutSharingTheirAuthenticator()
    {
        await using var host = await new RegistryAdminPolicyTests(fixture).CreateSutAsync();
        await using var sut = await new OperatorEnrollmentTests(fixture).CreateSutAsync(host, Guid.NewGuid(), false);
        var frontend = Path.Combine(fixture.RepoRoot, "src/frontend/identity-admin");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        await using var admin = sut.WithWebHostBuilder(builder => builder.UseWebRoot(Path.Combine(frontend, "dist/browser")));
        admin.UseKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(cert)));
        var server = admin.Services.GetRequiredService<IServer>();
        var address = Assert.Single(server.Features.Get<IServerAddressesFeature>()!.Addresses);
        await RunBrowserAsync(host, frontend, address);
    }

    private static async Task RunBrowserAsync(OperatorAdminTests.OperatorHost host, string frontend, string address)
    {
        using var browser = Process.Start(new ProcessStartInfo("node", "tests/operator-enrollment.mjs")
        {
            WorkingDirectory = frontend,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true
        })!;
        using var timer = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            await browser.StandardInput.WriteLineAsync(address);
            while (await browser.StandardOutput.ReadLineAsync(timer.Token) is { } prompt)
            {
                if (prompt is "operator" or "reviewer")
                {
                    await host.SqlAsync("UPDATE admin.last_factor SET step=step-1");
                    await browser.StandardInput.WriteLineAsync(JsonSerializer.Serialize(host.Credentials() with { Name = prompt }));
                }
                else
                {
                    Assert.True(TotpAlgorithm.TryBase32Decode(prompt, out var secret));
                    var step = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
                    await browser.StandardInput.WriteLineAsync(TotpAlgorithm.ComputeCode(secret, step));
                }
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
