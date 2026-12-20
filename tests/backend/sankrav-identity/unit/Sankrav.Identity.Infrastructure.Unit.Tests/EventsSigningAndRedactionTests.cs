using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Secrets;
using Serilog.Events;
using Serilog.Parsing;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class EventsSigningAndRedactionTests : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task EventEnvelopeSigner_SignsDeliveryAndRenewsRetryEnvelopeAndRejectsTampering()
    {
        var (derBase64, publicJwkJson) = SecretStoreKeyMaterialProvider.GenerateEventSigningKeyPair("ekid-test-1");
        Assert.DoesNotContain("PRIVATE KEY", derBase64, StringComparison.Ordinal);

        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(derBase64), out _);
        using var material = new EventSigningMaterial("ekid-test-1", rsa);

        var now = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var ev = new OutboxEventRow(
            Guid.NewGuid(), "retail", 1, Guid.NewGuid(), LifecycleEventTypes.SessionRevoked,
            now.AddSeconds(-2), 1, "{\"sid\":\"sid-1\"}", 1, null, "session", "sid-1", 1);

        var signed = EventEnvelopeSigner.SignDelivery(
            new DeliverySignRequest("https://accounts.sankrav.test", "retail", [ev], now, 300),
            material);
        Assert.False(signed.IsError);

        var handler = new JsonWebTokenHandler();
        var publicJwk = new JsonWebKey(publicJwkJson);
        var validation = await ValidateAsync(handler, signed.Value, "sankrav-events+jwt", "retail", publicJwk);
        Assert.True(validation.IsValid);

        var jwt = (JsonWebToken)validation.SecurityToken;
        Assert.Equal("ekid-test-1", jwt.Kid);
        var delivery = JsonSerializer.Deserialize(
            Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload),
            ContractJson.Default.Delivery)!;
        var singleEvent = Assert.Single(delivery.Events);
        Assert.Equal(ev.Id.ToString("D"), singleEvent.Id);
        Assert.Equal(ev.OccurredAtUtc.ToUnixTimeSeconds(), singleEvent.OccurredAt);

        // Retry with later timestamp renews envelope iat/exp while preserving event id and occurredAt.
        var retryNow = now.AddSeconds(45);
        var retrySigned = EventEnvelopeSigner.SignDelivery(
            new DeliverySignRequest("https://accounts.sankrav.test", "retail", [ev], retryNow, 300),
            material);
        Assert.False(retrySigned.IsError);
        var retryJwt = handler.ReadJsonWebToken(retrySigned.Value);
        var retryDelivery = JsonSerializer.Deserialize(
            Base64UrlEncoder.DecodeBytes(retryJwt.EncodedPayload),
            ContractJson.Default.Delivery)!;
        Assert.Equal(retryNow.ToUnixTimeSeconds(), retryDelivery.Iat);
        Assert.Equal(ev.Id.ToString("D"), retryDelivery.Events[0].Id);
        Assert.Equal(ev.OccurredAtUtc.ToUnixTimeSeconds(), retryDelivery.Events[0].OccurredAt);

        var tampered = signed.Value[..^6] + "AAAAAA";
        Assert.False((await ValidateAsync(handler, tampered, "sankrav-events+jwt", "retail", publicJwk)).IsValid);

        var huge = ev with { PayloadJson = "{\"sid\":\"" + new string('x', Profile.PayloadBytes) + "\"}" };
        Assert.Equal(Errors.Events.PayloadTooLarge, EventEnvelopeSigner.SignDelivery(
            new DeliverySignRequest("https://accounts.sankrav.test", "retail", [huge], now, 300), material).FirstError);
        Assert.Equal(Errors.Events.InvalidRequest, EventEnvelopeSigner.SignDelivery(
            new DeliverySignRequest("https://accounts.sankrav.test", "retail", [], now, 300), material).FirstError);
    }

    [Fact]
    public async Task EventEnvelopeSigner_SignsLogoutTokenWithoutNonceAndRejectsMissingBinding()
    {
        var (derBase64, publicJwkJson) = SecretStoreKeyMaterialProvider.GenerateEventSigningKeyPair("ekid-logout-1");
        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(derBase64), out _);
        using var material = new EventSigningMaterial("ekid-logout-1", rsa);

        var now = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var logout = EventEnvelopeSigner.SignLogoutToken(
            new LogoutTokenSignRequest("https://accounts.sankrav.test", "retail-web-local", "sid-1", null, "jti-1", now, 300),
            material);
        Assert.False(logout.IsError);

        var handler = new JsonWebTokenHandler();
        var publicJwk = new JsonWebKey(publicJwkJson);
        var check = await ValidateAsync(handler, logout.Value, "logout+jwt", "retail-web-local", publicJwk);
        Assert.True(check.IsValid);
        var logoutJwt = (JsonWebToken)check.SecurityToken;
        Assert.False(logoutJwt.TryGetClaim("nonce", out _));
        var parsedLogout = JsonSerializer.Deserialize(
            Base64UrlEncoder.DecodeBytes(logoutJwt.EncodedPayload),
            ContractJson.Default.Logout)!;
        Assert.Equal("sid-1", parsedLogout.Sid);
        Assert.Null(parsedLogout.Sub);
        Assert.True(parsedLogout.Events.ContainsKey(Profile.LogoutEvent));

        var missingBinding = EventEnvelopeSigner.SignLogoutToken(
            new LogoutTokenSignRequest("https://accounts.sankrav.test", "retail-web-local", null, null, "jti-2", now, 300),
            material);
        Assert.Equal(Errors.Events.InvalidRequest, missingBinding.FirstError);
    }

    private static Task<TokenValidationResult> ValidateAsync(
        JsonWebTokenHandler handler,
        string token,
        string expectedTyp,
        string audience,
        JsonWebKey key) =>
        handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "https://accounts.sankrav.test",
            ValidAudience = audience,
            ValidTypes = [expectedTyp],
            ValidAlgorithms = ["RS256"],
            IssuerSigningKey = key,
            ValidateLifetime = false,
        });

    [Fact]
    public async Task SecretStoreKeyMaterialProvider_LoadsEventSigningKeyFromDerAndPemAndRejectsInvalid()
    {
        var storePath = Path.Combine(_tempDir, "worker-keys.json");
        var store = new LocalFileSecretStore(Options.Create(new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = storePath,
        }));
        var provider = new SecretStoreKeyMaterialProvider(store);

        var (der, _) = SecretStoreKeyMaterialProvider.GenerateEventSigningKeyPair("ekid-der");
        await store.SetSecretAsync($"{SecretStoreKeyMaterialProvider.EventSigningKeyPrefix}ekid-der", der, default);
        await store.SetSecretAsync(
            $"{SecretStoreKeyMaterialProvider.EventSigningKeyPrefix}ekid-pem",
            SecretStoreKeyMaterialProvider.GenerateRsaPem(),
            default);
        await store.SetSecretAsync(
            $"{SecretStoreKeyMaterialProvider.EventSigningKeyPrefix}ekid-bad",
            "not-valid-base64!!!",
            default);

        var loadedDer = await provider.LoadEventSigningRsaAsync("ekid-der", default);
        Assert.False(loadedDer.IsError);
        loadedDer.Value.Dispose();

        var loadedPem = await provider.LoadEventSigningRsaAsync("ekid-pem", default);
        Assert.False(loadedPem.IsError);
        loadedPem.Value.Dispose();

        Assert.Equal(Errors.KeyCustody.KeyMaterialInvalid, (await provider.LoadEventSigningRsaAsync("ekid-bad", default)).FirstError);
        Assert.Equal(Errors.KeyCustody.KeyIdRequired, (await provider.LoadEventSigningRsaAsync(" ", default)).FirstError);
        Assert.Equal(Errors.KeyCustody.KeyNotFound, (await provider.LoadEventSigningRsaAsync("ekid-missing", default)).FirstError);
    }

    [Fact]
    public void LogEventRedactor_MasksSessionReferencesLogoutTokensAndServiceCredentials()
    {
        var redactor = new LogEventRedactor(maskPersonalData: true);
        var ev = new LogEvent(
            DateTimeOffset.UtcNow,
            LogEventLevel.Information,
            null,
            new MessageTemplateParser().Parse("Dispatch {Sid} {SessionId} {LogoutToken} {ServiceKey} {Detail}"),
            [
                new LogEventProperty("Sid", new ScalarValue("sid-secret-123")),
                new LogEventProperty("SessionId", new ScalarValue("sess-secret-456")),
                new LogEventProperty("LogoutToken", new ScalarValue("eyJhbGciOiJSUzI1NiJ9.payload.sig")),
                new LogEventProperty("X-Sankrav-Service-Key", new ScalarValue("svc-secret-789")),
                new LogEventProperty(
                    "Detail",
                    new ScalarValue("sid=sid-inline-1 logout_token=tok123 user=alice@sankrav.test +919876543210")),
            ]);

        var redacted = redactor.Redact(ev);
        Assert.Equal(LogEventRedactor.Masked, ((ScalarValue)redacted.Properties["Sid"]).Value);
        Assert.Equal(LogEventRedactor.Masked, ((ScalarValue)redacted.Properties["SessionId"]).Value);
        Assert.Equal(LogEventRedactor.Masked, ((ScalarValue)redacted.Properties["LogoutToken"]).Value);
        Assert.Equal(LogEventRedactor.Masked, ((ScalarValue)redacted.Properties["X-Sankrav-Service-Key"]).Value);
        var detail = (string)((ScalarValue)redacted.Properties["Detail"]).Value!;
        Assert.DoesNotContain("sid-inline-1", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("tok123", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("alice@sankrav.test", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("9876543210", detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EventHttpDispatcher_MissingIssuerUri_ReturnsTransientNeverPermanent()
    {
        await using var ds = Npgsql.NpgsqlDataSource.Create("Host=127.0.0.1;Port=1;Database=unused");
        var store = new LocalFileSecretStore(Options.Create(new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = Path.Combine(_tempDir, "empty.json"),
        }));
        using var keyCache = new WorkerEventSigningKeyCache(ds, new SecretStoreKeyMaterialProvider(store), TimeProvider.System);
        using var epCache = new ProductEndpointCache(ds, TimeProvider.System);
        var dispatcher = new EventHttpDispatcher(
            new FakeHttpFactory(),
            new ServiceCredentialProvider(store),
            keyCache,
            epCache,
            Options.Create(new SessionsEventsOptions()),
            Options.Create(new Sankrav.Identity.Application.Common.Options.IdentityPlatformOptions { IssuerUri = string.Empty }),
            TimeProvider.System);

        var row = new OutboxEventRow(
            Guid.NewGuid(), "retail", 1, Guid.NewGuid(), LifecycleEventTypes.SessionRevoked,
            DateTimeOffset.UtcNow, 1, "{\"sid\":\"s1\"}", 1, null, "session", "s1", 1);
        var res = await dispatcher.DispatchAsync("retail", [row], DateTimeOffset.UtcNow, default);
        Assert.Equal("issuer_unconfigured", res.ErrorCode);
        Assert.Empty(res.PermanentFailureIds);
    }

    private sealed class FakeHttpFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }
}
