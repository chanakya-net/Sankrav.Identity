using System.Text.Json;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class EventAcknowledgementContractTests
{
    [Fact]
    public void PublishedAcknowledgementUsesTheWorkerWireFormatAndSupportsPartialDelivery()
    {
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var partial = new EventAcknowledgement([first.ToString("D")]);
        var json = JsonSerializer.Serialize(partial, ContractJson.Default.EventAcknowledgement);
        Assert.Contains("\"acknowledgedIds\"", json, StringComparison.Ordinal);
        var acknowledged = LogoutWorkPlanner.TryParseReceipt(json);
        Assert.Contains(first, acknowledged);
        Assert.DoesNotContain(second, acknowledged);
        Assert.Empty(LogoutWorkPlanner.TryParseReceipt(
            JsonSerializer.Serialize(new EventAcknowledgement([]), ContractJson.Default.EventAcknowledgement)));
        // Existing case-insensitive Worker reader remains compatible with old receiver payloads.
        var legacy = JsonSerializer.Serialize(new { AcknowledgedIds = new[] { first.ToString("D"), second.ToString("D") } });
        Assert.Equal(2, LogoutWorkPlanner.TryParseReceipt(legacy).Count);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"acknowledgedIds":null}""")]
    [InlineData("""{"acknowledgedIds":[],"extra":1}""")]
    [InlineData("""{"acknowledgedIds":[],"acknowledgedIds":[]}""")]
    public void StrictPublishedReaderRejectsMissingDuplicateNullOrUnknownMembers(string body) =>
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize(body, ContractJson.Default.EventAcknowledgement));
}
