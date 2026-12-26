using System.Text;
using System.Text.Json;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class ReceiverReceiptTests
{
    [Fact]
    public async Task FullBatchAtLimitIsAcceptedButEvenWhitespaceAboveLimitIsNot()
    {
        var ids = Enumerable.Range(0, 100).Select(_ => Guid.NewGuid()).ToArray();
        var json = JsonSerializer.Serialize(new { AcknowledgedIds = ids }).PadRight(ReceiverReceipt.MaxBytes);
        using var exact = new StringContent(json);
        Assert.True(ids.ToHashSet().SetEquals(await ReceiverReceipt.ReadAsync(exact, default)));
        using var oversized = new StringContent(json + " ");
        Assert.Empty(await ReceiverReceipt.ReadAsync(oversized, default));
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json + new string(' ', 1000)));
        using var chunked = new StreamContent(stream);
        chunked.Headers.ContentLength = null;
        Assert.Empty(await ReceiverReceipt.ReadAsync(chunked, default));
    }

    [Fact]
    public void AmbiguousOrWronglyTypedAcksAreNeverCredited()
    {
        var id = Guid.NewGuid();
        Assert.Empty(LogoutWorkPlanner.TryParseReceipt($$"""{"AcknowledgedIds":[],"acknowledgedIds":["{{id}}"]}"""));
        Assert.Empty(LogoutWorkPlanner.TryParseReceipt($$"""{"acknowledgedIds":["{{id}}",null]}"""));
        Assert.Empty(LogoutWorkPlanner.TryParseReceipt($$"""{"acknowledgedIds":["{{id}}",3]}"""));
    }
}
