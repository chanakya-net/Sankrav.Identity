using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client.Unit.Tests;

public sealed class SignedMessageTests
{
    private static SdkFixture CreateSut() => new();

    private static Dictionary<string, object> Event(SdkFixture sut, string type, object payload, long position = 1) => new()
    {
        ["id"] = Guid.NewGuid().ToString("D"),
        ["sub"] = "opaque-subject",
        ["position"] = position,
        ["occurredAt"] = sut.Now,
        ["type"] = type,
        ["payloadVersion"] = 1,
        ["payload"] = payload,
    };

    private static Dictionary<string, object> Envelope(SdkFixture sut, params Dictionary<string, object>[] events) => new()
    {
        ["iss"] = SdkFixture.Issuer,
        ["aud"] = SdkFixture.Product,
        ["iat"] = sut.Now,
        ["exp"] = sut.Now + 90,
        ["events"] = events,
    };

    private static Dictionary<string, object> LogoutToken(SdkFixture sut) => new()
    {
        ["iss"] = SdkFixture.Issuer,
        ["aud"] = SdkFixture.ClientId,
        ["iat"] = sut.Now,
        ["exp"] = sut.Now + 90,
        ["jti"] = "logout-id",
        ["sid"] = "session",
        ["sub"] = "opaque-subject",
        ["events"] = new Dictionary<string, object> { [Profile.LogoutEvent] = new { } },
    };

    [Fact]
    public async Task EventAndLogoutUseSeparateEventKeyAndAudience()
    {
        using var sut = CreateSut();
        var events = Envelope(sut, Event(sut, "SessionRevoked", new { sid = "session" }));
        var verified = await sut.Validator.ValidateEventsAsync(sut.Sign(events, "sankrav-events+jwt", "events", sut.Events), default);
        Assert.Equal("session", Assert.IsType<SessionRevokedPayload>(EventPayloads.Read(Assert.Single(verified.Events))).Sid);
        var logout = await sut.Validator.ValidateLogoutAsync(sut.Sign(LogoutToken(sut), "logout+jwt", "events", sut.Events), default);
        Assert.Equal("session", logout.Sid);
        Assert.Equal("opaque-subject", logout.Sub);
        Assert.Single(sut.Handler.Requests, req => req.Path == "/.well-known/event-jwks");
        Assert.DoesNotContain(sut.Handler.Requests, req => req.Path == "/.well-known/jwks");
        await Assert.ThrowsAsync<IdentityClientException>(() =>
            sut.Validator.ValidateEventsAsync(sut.Sign(events, "sankrav-events+jwt", "events", sut.Oidc), default));
    }

    [Fact]
    public async Task EveryKnownPayloadTypeIsValidatedAndUnknownVersionFailsClosed()
    {
        using var sut = CreateSut();
        var inputs = new[]
        {
            Event(sut, "ProfileChanged", new { profileVersion = 1 }, 1),
            Event(sut, "ContactChanged", new { contactVersion = 2 }, 2),
            Event(sut, "VerificationWithdrawn", new { contactVersion = 3 }, 3),
            Event(sut, "SessionRevoked", new { sid = "sid" }, 4),
            Event(sut, "SecurityRevisionChanged", new { revision = 2 }, 5),
            Event(sut, "AccountDisabled", new { revision = 3 }, 6),
            Event(sut, "AccountEnabled", new { revision = 4 }, 7),
            Event(sut, "AccountClosed", new { revision = 5 }, 8),
            Event(sut, "DeletionReviewRequested", new { caseId = "case" }, 9),
        };
        var compact = sut.Sign(Envelope(sut, inputs), "sankrav-events+jwt", "events", sut.Events);
        var delivery = await sut.Validator.ValidateEventsAsync(compact, default);
        Assert.Equal(inputs.Length, delivery.Events.Length);
        inputs[0]["payloadVersion"] = 2;
        compact = sut.Sign(Envelope(sut, inputs), "sankrav-events+jwt", "events", sut.Events);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(compact, default));
    }

    [Theory]
    [InlineData("Unknown", "{}")]
    [InlineData("SessionRevoked", """{"sid":""}""")]
    [InlineData("AccountDisabled", """{"revision":0}""")]
    [InlineData("ProfileChanged", """{"profileVersion":1,"extra":"x"}""")]
    [InlineData("ProfileChanged", """{"profileVersion":1,"profileVersion":2}""")]
    public async Task InvalidPayloadsRejectWholeDelivery(string type, string raw)
    {
        using var sut = CreateSut();
        // Parse hostile raw JSON only to create a signed fixture. The SDK performs strict validation on receipt.
        using var json = JsonDocument.Parse(raw);
        var compact = sut.Sign(Envelope(sut, Event(sut, type, json.RootElement)), "sankrav-events+jwt", "events", sut.Events);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(compact, default));
    }

    [Fact]
    public async Task DuplicateIdsPositionsAndOversizedPayloadAreRejected()
    {
        using var sut = CreateSut();
        var first = Event(sut, "SessionRevoked", new { sid = "session" });
        var second = Event(sut, "SessionRevoked", new { sid = "other" }, 2);
        second["id"] = first["id"];
        var compact = sut.Sign(Envelope(sut, first, second), "sankrav-events+jwt", "events", sut.Events);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(compact, default));
        second["id"] = Guid.NewGuid().ToString("D");
        second["position"] = 1;
        compact = sut.Sign(Envelope(sut, first, second), "sankrav-events+jwt", "events", sut.Events);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(compact, default));
        first["payload"] = new { sid = new string('x', 4096) };
        compact = sut.Sign(Envelope(sut, first), "sankrav-events+jwt", "events", sut.Events);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(compact, default));
    }

    [Theory]
    [InlineData("nonce")]
    [InlineData("aud")]
    [InlineData("events")]
    [InlineData("sid")]
    public async Task LogoutRejectsMalformedOrMisaddressedMessages(string field)
    {
        using var sut = CreateSut();
        var token = LogoutToken(sut);
        token[field] = field == "sid" ? "" : "invalid";
        var compact = sut.Sign(token, "logout+jwt", "events", sut.Events);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateLogoutAsync(compact, default));
    }

    [Fact]
    public async Task HexCaseVariantsOfSameEventUuidCannotBypassDuplicateDetection()
    {
        using var sut = CreateSut();
        var first = Event(sut, "AccountDisabled", new { revision = 2 }, 1);
        var second = Event(sut, "AccountDisabled", new { revision = 3 }, 2);
        first["id"] = "abcdef00-0000-0000-0000-000000000001";
        second["id"] = "ABCDEF00-0000-0000-0000-000000000001";
        var compact = sut.Sign(Envelope(sut, first, second), "sankrav-events+jwt", "events", sut.Events);
        var error = await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(compact, default));
        Assert.Equal("invalid_token", error.Code);
    }

    [Fact]
    public async Task DenyingKeyEvictsTrustImmediatelyEvenWhileCached()
    {
        using var sut = CreateSut();
        var delivery = Envelope(sut, Event(sut, "AccountDisabled", new { revision = 1 }));
        var signed = sut.Sign(delivery, "sankrav-events+jwt", "events", sut.Events);
        await sut.Validator.ValidateEventsAsync(signed, default);
        sut.Configuration["DeniedKeyIds:0"] = "events";
        sut.Configuration.Reload();
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(signed, default));
        Assert.Single(sut.Handler.Requests, r => r.Path == "/.well-known/event-jwks");
    }

    [Fact]
    public async Task KeyRefreshIsBoundedAndDoesNotReuseExpiredKeysDuringOutage()
    {
        using var sut = CreateSut();
        var delivery = Envelope(sut, Event(sut, "AccountDisabled", new { revision = 1 }));
        var original = sut.Sign(delivery, "sankrav-events+jwt", "events", sut.Events);
        await sut.Validator.ValidateEventsAsync(original, default);
        using var newKey = RSA.Create(2048);
        var rotated = sut.Sign(delivery, "sankrav-events+jwt", "events-new", newKey);
        for (var i = 0; i < 3; i++)
        {
            await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(rotated, default));
        }
        Assert.Single(sut.Handler.Requests, r => r.Path == "/.well-known/event-jwks");
        sut.Clock.Advance(TimeSpan.FromSeconds(5));
        sut.Handler.Responses["/.well-known/event-jwks"] = () => SdkFixture.Json(SdkFixture.Jwks(newKey, "events-new"));
        await sut.Validator.ValidateEventsAsync(rotated, default);
        Assert.Equal(2, sut.Handler.Requests.Count(r => r.Path == "/.well-known/event-jwks"));
        sut.Clock.Advance(TimeSpan.FromSeconds(31));
        sut.Handler.Responses["/.well-known/event-jwks"] = () => SdkFixture.Json(new { }, HttpStatusCode.ServiceUnavailable);
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(rotated, default));
        await Assert.ThrowsAsync<IdentityClientException>(() => sut.Validator.ValidateEventsAsync(rotated, default));
        Assert.Equal(3, sut.Handler.Requests.Count(r => r.Path == "/.well-known/event-jwks"));
    }
}
