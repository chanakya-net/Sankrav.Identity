using System.Net;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class InvitationCancellationTests
{
    private const string Path = "/api/v1/invitations/cancel-offer";
    private static readonly InvitationReference Offer = new(Guid.NewGuid(), 1, "local:Simulated:");

    private static SdkFixture CreateSut()
    {
        var sut = new SdkFixture();
        sut.Configuration["CredentialReferences:Invitations"] = "identity--product-invitation--" + SdkFixture.ClientId;
        return sut;
    }

    [Fact]
    public async Task CancellingAnOfferWithoutARegisteredChallengeRequiresMatchingCancelledReceipt()
    {
        using var sut = CreateSut();
        var cancelled = new InvitationStatus(Offer, Offer.InvitationId, "Cancelled");
        sut.Handler.Responses[Path] = () => SdkFixture.Json(cancelled);
        Assert.Equal(cancelled, await sut.Invitations.CancelOfferAsync(Offer, default));
        var call = Assert.Single(sut.Handler.Requests);
        Assert.Equal("credential-identity--product-invitation--" + SdkFixture.ClientId, call.Bearer);
        Assert.DoesNotContain("email", call.Body, StringComparison.OrdinalIgnoreCase);
        foreach (var wrong in new[]
        {
            cancelled with { Delivery = "Queued" },
            cancelled with { ChallengeId = Guid.Empty },
            cancelled with { Offer = Offer with { Version = 2 } }
        })
        {
            sut.Handler.Responses[Path] = () => SdkFixture.Json(wrong);
            var failure = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Invitations.CancelOfferAsync(Offer, default));
            Assert.Equal("invalid_response", failure.Code);
        }
        var malformed = Offer with { InvitationId = Guid.Empty };
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Invitations.CancelOfferAsync(malformed, default));
    }

    [Theory]
    [InlineData("60", 60)]
    [InlineData("0", 1)]
    [InlineData("9000000", 3600)]
    [InlineData("Sun, 20 Dec 2026 10:02:00 GMT", 120)]
    [InlineData("invalid", null)]
    [InlineData(null, null)]
    public async Task BackoffUsesBoundedRetryAfterWithoutLeakingServerText(string? value, int? expected)
    {
        using var sut = CreateSut();
        sut.Handler.Responses[Path] = () =>
        {
            var response = SdkFixture.Raw("sensitive details", HttpStatusCode.TooManyRequests);
            response.Headers.Date = SdkFixture.Start;
            if (value != null)
            {
                response.Headers.TryAddWithoutValidation("Retry-After", value);
            }
            return response;
        };
        var result = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Invitations.CancelOfferAsync(Offer, default));
        Assert.Equal(429, result.StatusCode);
        Assert.Equal(expected, result.RetryAfterSeconds);
        Assert.DoesNotContain("sensitive details", result.ToString(), StringComparison.Ordinal);
    }
}
