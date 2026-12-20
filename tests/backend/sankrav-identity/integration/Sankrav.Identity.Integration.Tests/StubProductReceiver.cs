using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Integration.Tests;

internal enum StubFaultMode
{
    None,
    FailNextCount,
    DuplicateAfterRecordOnce,
    RejectMalformed,
    Delay,
}

internal sealed record ReceivedEventEnvelope(
    string Product,
    string Kid,
    long Iat,
    long Exp,
    LifecycleEvent[] Events,
    DateTimeOffset ReceivedAtUtc);

internal sealed record ReceivedLogoutToken(
    string Product,
    string ClientId,
    string Kid,
    string Jti,
    string? Sid,
    string? Sub,
    DateTimeOffset ReceivedAtUtc);

internal sealed class StubProductEndpointState(string product, string expectedCredential, string expectedIssuer)
{
    public string Product { get; } = product;
    public string ExpectedCredential { get; } = expectedCredential;
    public string ExpectedIssuer { get; } = expectedIssuer;

    public StubFaultMode FaultMode { get; set; } = StubFaultMode.None;
    public int RemainingFailures { get; set; }
    public TimeSpan InjectedDelay { get; set; } = TimeSpan.Zero;
    public string? RejectEventId { get; set; }
    public HashSet<string> RejectEventIds { get; } = [with(StringComparer.OrdinalIgnoreCase)];
    public HashSet<string> RejectEventTypes { get; } = [with(StringComparer.Ordinal)];
    public bool FailLogout { get; set; }
    public HashSet<string> FailLogoutClientIds { get; } = [with(StringComparer.Ordinal)];
    public TimeSpan FailedLogoutDelay { get; set; } = TimeSpan.Zero;
    public Action? OnEventPost { get; set; }
    public HttpStatusCode InvalidTokenStatus { get; set; } = HttpStatusCode.Unauthorized;
    public Func<Task>? OnBeforeEventResponseAsync { get; set; }
    public ConcurrentQueue<ReceivedEventEnvelope> Envelopes { get; } = new();
    public ConcurrentQueue<ReceivedLogoutToken> Logouts { get; } = new();
    public ConcurrentDictionary<string, byte> SeenEventIds { get; } = new(StringComparer.Ordinal);
    public ConcurrentDictionary<string, byte> SeenLogoutJtis { get; } = new(StringComparer.Ordinal);
    public ConcurrentQueue<double> DeliveryLatenciesMs { get; } = new();
    public int DuplicateEventHits => Volatile.Read(ref _duplicateHits);
    public int RejectedRequests => Volatile.Read(ref _rejectedRequests);

    private int _duplicateHits;
    private int _rejectedRequests;

    public void RecordDuplicate() => Interlocked.Increment(ref _duplicateHits);
    public void RecordRejected() => Interlocked.Increment(ref _rejectedRequests);
}

internal sealed class StubProductReceiverHandler(
    Func<CancellationToken, Task<string>> fetchJwksAsync,
    TimeProvider clock) : HttpMessageHandler
{
    private readonly JsonWebTokenHandler _jwtHandler = new() { MaximumTokenSizeInBytes = 1024 * 1024 };
    private readonly ConcurrentDictionary<string, StubProductEndpointState> _endpoints = new(StringComparer.OrdinalIgnoreCase);

    public StubProductEndpointState Register(string host, string product, string credential, string issuer)
    {
        var state = new StubProductEndpointState(product, credential, issuer);
        _endpoints[host] = state;
        return state;
    }

    public IHttpClientFactory CreateClientFactory() => new SingleHandlerFactory(this);

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var host = request.RequestUri?.Host ?? string.Empty;
        if (!_endpoints.TryGetValue(host, out var state))
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        if (state.FaultMode == StubFaultMode.Delay && state.InjectedDelay > TimeSpan.Zero)
        {
            await Task.Delay(state.InjectedDelay, cancellationToken);
        }

        var auth = request.Headers.Authorization;
        if (auth is null
            || !string.Equals(auth.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(auth.Parameter, state.ExpectedCredential, StringComparison.Ordinal))
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }

        var path = request.RequestUri?.AbsolutePath ?? string.Empty;
        if (path.EndsWith("/backchannel-logout", StringComparison.OrdinalIgnoreCase))
        {
            return await HandleLogoutAsync(request, state, cancellationToken);
        }

        return await HandleEventsAsync(request, state, cancellationToken);
    }

    private async Task<HttpResponseMessage> HandleEventsAsync(
        HttpRequestMessage request,
        StubProductEndpointState state,
        CancellationToken cancellationToken)
    {
        if (state.FaultMode == StubFaultMode.RejectMalformed)
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }

        if (state.FaultMode == StubFaultMode.FailNextCount && state.RemainingFailures > 0)
        {
            state.RemainingFailures--;
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }

        state.OnEventPost?.Invoke();
        var rawJws = await request.Content!.ReadAsStringAsync(cancellationToken);
        var validated = await ValidateJwsAsync(rawJws, "sankrav-events+jwt", state.ExpectedIssuer, state.Product, cancellationToken);
        if (validated is null)
        {
            state.RecordRejected();
            return new HttpResponseMessage(state.InvalidTokenStatus);
        }

        var (jwt, payloadBytes) = validated.Value;
        var delivery = JsonSerializer.Deserialize(payloadBytes, ContractJson.Default.Delivery);
        if (delivery?.Events is not { Length: > 0 and <= Profile.DeliveryLimit })
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }

        var now = clock.GetUtcNow();
        foreach (var ev in delivery.Events)
        {
            if (IsRejectedEvent(state, ev) || !Profile.Fits(ev.Payload) || ev.PayloadVersion != 1 || ev.Position < 1)
            {
                state.RecordRejected();
                return new HttpResponseMessage(HttpStatusCode.BadRequest);
            }
        }

        var ackIds = new List<string>(delivery.Events.Length);
        foreach (var ev in delivery.Events)
        {
            if (!state.SeenEventIds.TryAdd(ev.Id, 0))
            {
                state.RecordDuplicate();
            }
            else
            {
                var latency = Math.Max(0.0, (now - DateTimeOffset.FromUnixTimeSeconds(ev.OccurredAt)).TotalMilliseconds);
                state.DeliveryLatenciesMs.Enqueue(latency);
            }

            ackIds.Add(ev.Id);
        }

        state.Envelopes.Enqueue(new ReceivedEventEnvelope(state.Product, jwt.Kid, delivery.Iat, delivery.Exp, delivery.Events, now));

        if (state.FaultMode == StubFaultMode.DuplicateAfterRecordOnce)
        {
            state.FaultMode = StubFaultMode.None;
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }

        if (state.OnBeforeEventResponseAsync is not null)
        {
            await state.OnBeforeEventResponseAsync();
        }

        var receiptJson = JsonSerializer.Serialize(new { acknowledgedIds = ackIds });
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(receiptJson, Encoding.UTF8, "application/json"),
        };
    }

    private async Task<HttpResponseMessage> HandleLogoutAsync(
        HttpRequestMessage request,
        StubProductEndpointState state,
        CancellationToken cancellationToken)
    {
        if (state.FailLogout)
        {
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }

        var formBody = await request.Content!.ReadAsStringAsync(cancellationToken);
        var parsed = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(formBody);
        var token = parsed["logout_token"].ToString();
        if (string.IsNullOrWhiteSpace(token))
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }

        var rawJwt = _jwtHandler.ReadJsonWebToken(token);
        var aud = rawJwt.Audiences.FirstOrDefault() ?? string.Empty;
        if (state.FailLogoutClientIds.Contains(aud))
        {
            if (state.FailedLogoutDelay > TimeSpan.Zero)
            {
                await Task.Delay(state.FailedLogoutDelay, cancellationToken);
            }

            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }
        var validated = await ValidateJwsAsync(token, "logout+jwt", state.ExpectedIssuer, aud, cancellationToken);
        if (validated is null)
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }

        var (jwt, payloadBytes) = validated.Value;
        if (jwt.TryGetClaim("nonce", out _))
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }

        var logout = JsonSerializer.Deserialize(payloadBytes, ContractJson.Default.Logout);
        if (logout is null
            || string.IsNullOrWhiteSpace(logout.Jti)
            || (string.IsNullOrWhiteSpace(logout.Sid) && string.IsNullOrWhiteSpace(logout.Sub))
            || !logout.Events.TryGetValue(Profile.LogoutEvent, out var marker)
            || marker.ValueKind != JsonValueKind.Object
            || marker.EnumerateObject().Any())
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }

        if (!state.SeenLogoutJtis.TryAdd(logout.Jti, 0))
        {
            state.RecordRejected();
            return new HttpResponseMessage(HttpStatusCode.Conflict);
        }

        state.Logouts.Enqueue(new ReceivedLogoutToken(
            state.Product, aud, jwt.Kid, logout.Jti, logout.Sid, logout.Sub, clock.GetUtcNow()));
        return new HttpResponseMessage(HttpStatusCode.OK);
    }

    private async Task<(JsonWebToken Jwt, byte[] PayloadBytes)?> ValidateJwsAsync(
        string compactJws,
        string expectedTyp,
        string expectedIssuer,
        string expectedAudience,
        CancellationToken cancellationToken)
    {
        if (!_jwtHandler.CanReadToken(compactJws))
        {
            return null;
        }

        var header = _jwtHandler.ReadJsonWebToken(compactJws);
        if (!string.Equals(header.Alg, "RS256", StringComparison.Ordinal) || string.IsNullOrWhiteSpace(header.Kid))
        {
            return null;
        }

        var jwksJson = await fetchJwksAsync(cancellationToken);
        var jwks = new JsonWebKeySet(jwksJson);
        var key = jwks.GetSigningKeys().FirstOrDefault(k => string.Equals(k.KeyId, header.Kid, StringComparison.Ordinal));
        if (key is null)
        {
            return null;
        }

        var result = await _jwtHandler.ValidateTokenAsync(compactJws, new TokenValidationParameters
        {
            ValidIssuer = expectedIssuer,
            ValidAudience = expectedAudience,
            ValidTypes = [expectedTyp],
            ValidAlgorithms = ["RS256"],
            IssuerSigningKey = key,
            ValidateIssuerSigningKey = true,
            ValidateLifetime = false,
            ClockSkew = TimeSpan.FromSeconds(60),
        });
        if (!result.IsValid)
        {
            return null;
        }

        var jwt = (JsonWebToken)result.SecurityToken;
        var nowUnix = clock.GetUtcNow().ToUnixTimeSeconds();
        if (!jwt.TryGetPayloadValue<long>("iat", out var iat) || iat > nowUnix + 60
            || !jwt.TryGetPayloadValue<long>("exp", out var exp) || exp <= iat || exp - iat > 300
            || exp < nowUnix - 60)
        {
            return null;
        }

        return (jwt, Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
    }

    private static bool IsRejectedEvent(StubProductEndpointState state, LifecycleEvent ev) =>
        (!string.IsNullOrEmpty(state.RejectEventId)
         && string.Equals(ev.Id, state.RejectEventId, StringComparison.OrdinalIgnoreCase))
        || state.RejectEventIds.Contains(ev.Id)
        || state.RejectEventTypes.Contains(ev.Type);

    private sealed class SingleHandlerFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }
}
