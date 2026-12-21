using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using static Sankrav.Identity.Integration.Tests.Stage6StatusAndSignalsIntegrationTests;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class StatusVolumeTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task WarmStatusBatchesReportLatencyAndThroughput()
    {
        var temp = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(temp.FullName, "host.json");
            var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: path);
            await using var host = new IdentityHostFactory(db.HostRuntimeConnectionString, path,
                db.LatestMigrationId, new QueryCountInterceptor());
            using var client = host.CreateClient();
            var credentials = host.Services.GetRequiredService<IServiceCredentialProvider>();
            var key = (await credentials.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
            var actor = Guid.Parse("20000000-0000-0000-0000-000000000001");
            var batch = new List<Binding>();
            for (var i = 0; i < 10; i++)
            {
                var sid = $"status-volume-{i}";
                await SeedSessionAndBindingAsync(db.DeployerConnectionString, new(actor, sid, "retail-web-local", "retail", 1));
                batch.Add(new(actor.ToString("D"), sid));
            }
            var body = JsonSerializer.Serialize(new StatusRequest([.. batch]), ContractJson.Default.StatusRequest);
            await MeasureAsync(client, body, key);
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    private static async Task MeasureAsync(HttpClient client, string body, string key)
    {
        var timings = new double[1200];
        for (var i = 0; i < 60; i++)
        {
            using var warm = await PostJsonAsync(client, "/api/v1/status", body, key);
            warm.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(await warm.Content.ReadAsStringAsync());
            Assert.All(json.RootElement.GetProperty("items").EnumerateArray(),
                row => Assert.True(row.GetProperty("active").GetBoolean()));
        }
        var total = Stopwatch.StartNew();
        await Parallel.ForEachAsync(Enumerable.Range(0, timings.Length), new ParallelOptions { MaxDegreeOfParallelism = 6 },
            async (index, _) =>
            {
                var start = Stopwatch.GetTimestamp();
                using var result = await PostJsonAsync(client, "/api/v1/status", body, key);
                timings[index] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                result.EnsureSuccessStatusCode();
            });
        total.Stop();
        Array.Sort(timings);
        Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
            "STATUS_LOAD workers=6 samples=1200 batch=10 p50={0:F2}ms p95={1:F2}ms p99={2:F2}ms req_per_sec={3:F2}",
            timings[599], timings[1139], timings[1187], timings.Length / total.Elapsed.TotalSeconds));
    }
}
