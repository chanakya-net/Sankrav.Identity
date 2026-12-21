using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sankrav.Identity.Publisher;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class PublishingBrowserTests(SharedPostgresFixture fixture)
{
    [Fact(Explicit = true)]
    public async Task RegistrationResumesAndIndependentOperatorCanQueueVerification()
    {
        await using var app = await new OperatorAdminTests(fixture).CreateSutAsync();
        await app.SqlAsync("""
            UPDATE admin.operator_account SET grants=grants || ARRAY['applications.approve','applications.validate']
              WHERE name='operator';
            WITH reviewer AS (
              INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
              SELECT gen_random_uuid(),'reviewer',gen_random_uuid(),'active',grants,product_scopes
              FROM admin.operator_account WHERE name='operator' RETURNING id
            )
            INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret)
            SELECT reviewer.id, f.password_hash, f.totp_secret FROM reviewer
            CROSS JOIN admin.operator_factor f JOIN admin.operator_account o ON o.id=f.operator_id WHERE o.name='operator';
            INSERT INTO identity_workload_directory VALUES ('inventory-server','inventory team','development',
                ARRAY['https://product.test'],'https://receiver.test',ARRAY['10.0.0.1'],ARRAY['192.0.2.1'],
                gen_random_uuid(),'proof',now()+interval '1 day','certificate');
            """);
        var frontend = Path.Combine(fixture.RepoRoot, "src/frontend/identity-admin");
        var assets = Path.Combine(frontend, "dist/browser");
        Assert.True(File.Exists(Path.Combine(assets, "index.html")), "Build the Admin web client first.");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        await using var admin = app.WithWebHostBuilder(builder => builder.UseWebRoot(assets)
            .UseSetting("IdentityPlatform:IssuerUri", "https://issuer.test"));
        admin.UseKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(cert)));
        var server = admin.Services.GetRequiredService<IServer>();
        var address = Assert.Single(server.Features.Get<IServerAddressesFeature>()!.Addresses);
        await RunWithPublisherAsync(app, frontend, address);
    }

    private async Task RunWithPublisherAsync(OperatorAdminTests.OperatorHost app, string frontend, string address)
    {
        await using var db = await new PublisherTests(fixture).CreateSutAsync(app.Owner);
        var folder = Directory.CreateTempSubdirectory();
        using var worker = new ServerReviewWorker(db, PublisherTests.Configuration(folder, "development"),
            new ServerDecisionTests.Network(), NullLogger<ServerReviewWorker>.Instance);
        try
        {
            await worker.StartAsync(CancellationToken.None);
            await RunBrowserAsync(app, frontend, address);
        }
        finally
        {
            await worker.StopAsync(CancellationToken.None);
            folder.Delete(true);
        }
    }

    private static async Task RunBrowserAsync(OperatorAdminTests.OperatorHost app, string frontend, string address)
    {
        using var browser = Process.Start(new ProcessStartInfo("node", "tests/publishing.mjs")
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
                Assert.True(prompt is "operator" or "reviewer");
                // Model the isolated workload polling with its test certificate. The second server stays unobserved.
                await app.SqlAsync("""
                    UPDATE admin.last_factor SET step=step-1;
                    UPDATE admin.server_request SET seen_at=now(),certificate_expiry=now()+interval '60 days'
                    WHERE workload='test-web-local' AND certificate=repeat('AB',32) AND seen_at IS NULL;
                    """);
                await browser.StandardInput.WriteLineAsync(JsonSerializer.Serialize(app.Credentials() with { Name = prompt }));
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
