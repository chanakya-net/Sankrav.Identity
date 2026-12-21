using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class InvitationTests
{
    private const string Route = "/api/v1/invitations/";
    private const string Reference = "identity--product-invitation--" + SdkFixture.ClientId;
    private static readonly InvitationReference Offer = new(Guid.NewGuid(), 1, "local:Simulated:");
    private static readonly InvitationLookup Lookup = new(Offer, Guid.NewGuid());
    private static readonly InvitationHandoff Handoff = new(Lookup, SdkFixture.Verifier);

    private static SdkFixture CreateSut()
    {
        var sut = new SdkFixture();
        sut.Configuration["CredentialReferences:Invitations"] = Reference;
        return sut;
    }

    [Fact]
    public async Task DedicatedClientCredentialIsUsedOnlyForInvitationOperations()
    {
        using var sut = CreateSut();
        var status = new InvitationStatus(Offer, Lookup.ChallengeId, "Queued", "ra***@test.invalid");
        var request = new RegisterInvitation(Offer, "ravi@test.invalid", SdkFixture.Start.AddDays(1), "join");
        sut.Handler.Responses[Route + "register"] = () => SdkFixture.Json(status);
        sut.Handler.Responses[Route + "status"] = () => SdkFixture.Json(status with { Delivery = "Submitted" });
        sut.Handler.Responses[Route + "cancel"] = () => SdkFixture.Json(status with { Delivery = "Cancelled" });
        Assert.Equal(status, await sut.Invitations.RegisterAsync(request, default));
        Assert.Equal("Submitted", (await sut.Invitations.StatusAsync(Lookup, default)).Delivery);
        Assert.Equal("Cancelled", (await sut.Invitations.CancelAsync(Lookup, default)).Delivery);
        Assert.Equal(SdkFixture.ClientId, sut.Handler.InvitationClient);
        Assert.All(sut.Handler.Requests, call =>
        {
            Assert.Equal("credential-" + Reference, call.Bearer);
            Assert.Empty(call.Query);
            Assert.DoesNotContain("role", call.Body, StringComparison.OrdinalIgnoreCase);
        });
        Assert.DoesNotContain(request.Email, request.ToString(), StringComparison.Ordinal);
        var mismatch = status with { ChallengeId = Guid.NewGuid() };
        sut.Handler.Responses[Route + "status"] = () => SdkFixture.Json(mismatch);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Invitations.StatusAsync(Lookup, default));
        var expired = request with { Expires = SdkFixture.Start };
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Invitations.RegisterAsync(expired, default));
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Invitations.CancelAsync(new(Offer, Guid.Empty), default));
        Assert.Equal(4, sut.Handler.Requests.Count);
    }

    [Fact]
    public async Task WrongCredentialPurposeFailsBeforeAnyRequest()
    {
        using var sut = CreateSut();
        sut.Configuration["CredentialReferences:Invitations"] = "identity--product-signal--" + SdkFixture.Product;
        await Assert.ThrowsAsync<OptionsValidationException>(() => sut.Invitations.StatusAsync(Lookup, default));
        Assert.Empty(sut.Handler.Requests);
    }

    [Fact]
    public async Task ResolutionRejectsMismatchedIdentitySessionOfferRevisionOrFreshness()
    {
        using var sut = CreateSut();
        var client = sut.Invitations;
        var input = new ResolveInvitation(Handoff, "subject", "sid", 3);
        var valid = new InvitationEvidence(Lookup, SdkFixture.Issuer, "subject", "sid", 3, 7, SdkFixture.Start.AddMinutes(1));
        sut.Handler.Responses[Route + "resolve"] = () => SdkFixture.Json(valid);
        Assert.Equal(valid, await client.ResolveAsync(input, default));
        var invalid = new[]
        {
            valid with { Invitation = Lookup with { ChallengeId = Guid.NewGuid() } },
            valid with { Invitation = Lookup with { Offer = Offer with { Version = 2 } } },
            valid with { Invitation = Lookup with { Offer = Offer with { Workspace = "foreign" } } },
            valid with { Issuer = "https://foreign.test" },
            valid with { Subject = "foreign" },
            valid with { Sid = "foreign" },
            valid with { SecurityRevision = 4 },
            valid with { ContactVersion = -1 },
            valid with { Expires = SdkFixture.Start },
            valid with { Expires = SdkFixture.Start.AddMinutes(6) }
        };
        foreach (var item in invalid)
        {
            sut.Handler.Responses[Route + "resolve"] = () => SdkFixture.Json(item);
            var failure = await Assert.ThrowsAsync<IdentityClientException>(() => client.ResolveAsync(input, default));
            Assert.Equal("invalid_response", failure.Code);
        }
        await Assert.ThrowsAsync<IdentityClientException>(() => client.ResolveAsync(input with { Sid = "" }, default));
        Assert.DoesNotContain(Handoff.Token, input.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void HandoffEncodingIsBoundedAndStrict()
    {
        var encoded = Handoff.Encode();
        Assert.True(InvitationHandoff.TryDecode(encoded, out var decoded));
        Assert.Equal(Handoff, decoded);
        Assert.DoesNotContain(Handoff.Token, Handoff.ToString(), StringComparison.Ordinal);
        var invalid = Handoff with { Token = "bad" };
        Assert.Throws<InvalidOperationException>(() => invalid.Encode());
        var raw = JsonSerializer.Serialize(Handoff, ContractJson.Default.InvitationHandoff);
        foreach (var value in new[] { "", "A", "invalid!", new string('a', 1025), encoded + "=", Encode("{\"role\":\"Admin\"," + raw[1..]),
            Encode(JsonSerializer.Serialize(invalid, ContractJson.Default.InvitationHandoff)) })
        {
            Assert.False(InvitationHandoff.TryDecode(value, out _));
        }
    }

    private static string Encode(string value) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(value));
}
