using System.Text;

namespace Sankrav.Identity.Infrastructure.Events;

internal static class ReceiverReceipt
{
    internal const int MaxBytes = 16 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static async Task<HashSet<Guid>> ReadAsync(HttpContent content, CancellationToken ct)
    {
        if (content.Headers.ContentLength is > MaxBytes)
        {
            return [];
        }

        var buffer = new byte[MaxBytes + 1];
        await using var stream = await content.ReadAsStreamAsync(ct);
        var length = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken: ct);
        if (length > MaxBytes || (content.Headers.ContentLength is long declared && declared != length))
        {
            return [];
        }

        try
        {
            return LogoutWorkPlanner.TryParseReceipt(StrictUtf8.GetString(buffer, 0, length));
        }
        catch (DecoderFallbackException)
        {
            return [];
        }
    }
}
