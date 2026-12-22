using System.Collections.Concurrent;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

/// <summary>A local OTLP/HTTP endpoint that records what an exporter really sends.</summary>
internal sealed class OtlpCollector : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly ConcurrentQueue<Received> _requests = new();

    private OtlpCollector()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _app = builder.Build();
        _app.Run(async (HttpContext context) =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body, context.RequestAborted);
            // Protobuf keeps text fields as plain UTF-8, so a test can search the body for them.
            _requests.Enqueue(new Received(
                context.Request.Path.Value!, context.Request.Headers["api-key"].ToString(), Encoding.UTF8.GetString(body.ToArray())));
        });
    }

    public string Origin => _app.Urls.Single();

    public IHostEnvironment Environment => _app.Environment;

    public IReadOnlyCollection<Received> Requests => _requests;

    public static async Task<OtlpCollector> StartAsync()
    {
        var collector = new OtlpCollector();
        await collector._app.StartAsync();
        return collector;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    internal sealed record Received(string Path, string ApiKey, string Body);
}

/// <summary>Sets environment variables and puts the previous values back when disposed.</summary>
internal sealed class ExporterEnvironment : IDisposable
{
    private readonly Dictionary<string, string?> _saved;

    public ExporterEnvironment(Dictionary<string, string?> settings)
    {
        _saved = settings.Keys.ToDictionary(key => key, Environment.GetEnvironmentVariable);
        Apply(settings);
    }

    public void Dispose() => Apply(_saved);

    private static void Apply(Dictionary<string, string?> settings)
    {
        foreach (var (key, value) in settings)
        {
            Environment.SetEnvironmentVariable(key, value);
        }
    }
}
