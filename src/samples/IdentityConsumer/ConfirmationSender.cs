using System.Text.Json;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;

// Product-side, single-process example. Commit the business change and receipt together in a multi-replica application.
internal sealed class ConfirmationSender(IdentityRuntime runtime, IHostEnvironment environment) : BackgroundService
{
    internal static void Schedule(string root, string product, LifecycleEvent item)
    {
        var directory = Path.Combine(root, product);
        Directory.CreateDirectory(directory);
        var eventId = Guid.Parse(item.Id);
        var path = Path.Combine(directory, eventId.ToString("N"));
        if (File.Exists(path + ".sent") || File.Exists(path + ".json"))
        {
            return;
        }
        var receipt = new ApplicationReceipt(Guid.NewGuid(), eventId, item.Position, DateTimeOffset.UtcNow, "applied");
        var temp = Path.Combine(directory, receipt.ReceiptId.ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, receipt);
                stream.Flush(true);
            }
            File.Move(temp, path + ".json");
        }
        catch (IOException) when (File.Exists(path + ".json"))
        {
            // The identical event was already applied.
        }
        finally
        {
            File.Delete(temp);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
            var connection = runtime.Active.FirstOrDefault(c => c.EventConfirmation);
            if (connection == null)
            {
                continue;
            }
            var directory = Path.Combine(environment.ContentRootPath, ".receipts", connection.Product);
            if (!Directory.Exists(directory))
            {
                continue;
            }
            foreach (var path in Directory.EnumerateFiles(directory, "*.json").Take(100))
            {
                try
                {
                    var receipt = JsonSerializer.Deserialize<ApplicationReceipt>(await File.ReadAllBytesAsync(path, stoppingToken))!;
                    await connection.ProductClient.ApplyReceiptAsync(receipt, stoppingToken);
                    File.Move(path, Path.ChangeExtension(path, ".sent"), true);
                }
                catch (Exception ex) when (ex is IdentityClientException or IOException)
                {
                    // The provider may still be committing delivery. Retry the exact persisted receipt.
                }
            }
        }
    }
}
