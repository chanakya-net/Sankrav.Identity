using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Sankrav.Identity.AspNetCore;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;

internal sealed class Secrets(IConfiguration config) : IIdentityCredentialSource
{
    public ValueTask<string> GetAsync(string reference, CancellationToken ct) =>
        ValueTask.FromResult(config["Credentials:" + reference] ?? throw new IdentityClientException("unavailable"));
}

internal sealed class LocalPolicy(IConfiguration config, IProductIdentityClient client) : IIdentityCompletion
{
    public async Task<IResult> CompleteAsync(HttpContext http, IdentityResult identity, string page, CancellationToken ct)
    {
        var status = await client.CheckAsync(new StatusRequest([new(identity.Sub, identity.Sid)]), ct);
        var allowed = status.Items is [{ Active: true } active] && active.Revision == identity.SecurityRevision
            && identity.Sub == config["AllowedSubject"] && identity.Iss == config["AllowedIssuer"];
        if (http.RequestServices.GetService<IdentityRuntime>() is { } runtime && identity.Sub == config["AllowedSubject"])
        {
            var binding = http.RequestServices.GetRequiredService<IdentityRuntimeConnection>();
            await runtime.ReportSmokeAsync(binding, allowed, ct);
        }
        return Results.Ok(new { allowed });
    }
}

// A restart invalidates every outstanding attempt. Use a transactional shared store for a replicated application.
internal sealed class Attempts : IIdentityAttemptStore
{
    private sealed record Row(string? Data, int Stage, DateTimeOffset Until);
    private readonly ConcurrentDictionary<string, Row> _items = new();

    public Task CreateAsync(string key, string data, DateTimeOffset expires, CancellationToken ct)
    {
        foreach (var item in _items.Where(x => x.Value.Until <= DateTimeOffset.UtcNow))
        {
            _items.TryRemove(item);
        }
        if (_items.Count >= 1000 || !_items.TryAdd(key, new(data, 0, expires)))
        {
            throw new IdentityClientException("unavailable");
        }
        return Task.CompletedTask;
    }

    public Task<string?> ClaimAsync(string key, DateTimeOffset now, CancellationToken ct) =>
        Task.FromResult(_items.TryGetValue(key, out var row) && row.Stage == 0 && row.Until > now
            && _items.TryUpdate(key, new(null, 1, row.Until), row) ? row.Data : null);

    public Task<bool> StageAsync(string key, string data, DateTimeOffset expires, CancellationToken ct) =>
        Task.FromResult(_items.TryGetValue(key, out var row) && row.Stage == 1 && row.Until >= expires
            && _items.TryUpdate(key, new(data, 2, expires), row));

    public Task<string?> TakeAsync(string key, DateTimeOffset now, CancellationToken ct) =>
        Task.FromResult(_items.TryRemove(key, out var row) && row.Stage == 2 && row.Until > now ? row.Data : null);

    public Task CancelAsync(string key, CancellationToken ct)
    {
        _items.TryRemove(key, out _);
        return Task.CompletedTask;
    }
}

// No local sessions exist in this sample. Store a durable digest of each verified item, never the raw token.
internal sealed class Inbox(IHostEnvironment environment, IdentityRuntime? runtime = null) : IIdentityInbox
{
    private readonly string _directory = Path.Combine(environment.ContentRootPath, ".receipts");
    public Task<bool> CommitAsync(Delivery delivery, CancellationToken ct)
    {
        foreach (var item in delivery.Events)
        {
            if (!Record("event", item.Id, JsonSerializer.SerializeToUtf8Bytes(item)))
            {
                return Task.FromResult(false);
            }
            if (runtime?.Active.Any(p => p.Product == delivery.Aud && p.EventConfirmation) == true)
            {
                ConfirmationSender.Schedule(_directory, delivery.Aud, item);
            }
        }
        return Task.FromResult(true);
    }

    public Task<bool> LogoutAsync(Logout logout, CancellationToken ct) =>
        Task.FromResult(Record("logout", logout.Jti, JsonSerializer.SerializeToUtf8Bytes(logout)));

    private bool Record(string kind, string id, byte[] data)
    {
        Directory.CreateDirectory(_directory);
        var path = Path.Combine(_directory, kind + Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(id))));
        var temp = path + Guid.NewGuid().ToString("N");
        var hash = SHA256.HashData(data);
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(hash);
                stream.Flush(true);
            }
            File.Move(temp, path);
            return true;
        }
        catch (IOException) when (File.Exists(path))
        {
            return CryptographicOperations.FixedTimeEquals(hash, File.ReadAllBytes(path));
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
