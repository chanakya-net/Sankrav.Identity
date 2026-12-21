using System.Collections.Frozen;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace Sankrav.Identity.Client;

public sealed record IdentityBindingTrust(
    string Issuer, string Publisher, string Workload, string[] PublicOrigins, string ReceiverOrigin)
{
    public string CallbackPath { get; init; } = "/auth/identity/callback";
    public string LogoutReturnPath { get; init; } = "/auth/identity/signed-out";
    public string EventPath { get; init; } = "/internal/identity/events";
    public string BackchannelPath { get; init; } = "/internal/identity/backchannel-logout";
    public bool AllowEventConfirmation { get; init; }
    public bool AllowInvitations { get; init; }
    public string[] RequiredMethods { get; init; } = ["mfa"];

    internal void Validate()
    {
        if (!Origin(Issuer) || !Origin(Publisher) || !Origin(ReceiverOrigin) || PublicOrigins is not { Length: > 0 }
            || PublicOrigins.Any(o => !Origin(o) || o == ReceiverOrigin) || string.IsNullOrWhiteSpace(Workload)
            || !IdentityClientOptions.ValidPath(CallbackPath) || !IdentityClientOptions.ValidPath(LogoutReturnPath)
            || !IdentityClientOptions.ValidPath(EventPath) || !IdentityClientOptions.ValidPath(BackchannelPath)
            || CallbackPath == LogoutReturnPath || EventPath == BackchannelPath)
        {
            throw new ArgumentException("Invalid binding trust or web routes.");
        }
    }

    private static bool Origin(string origin) =>
        IdentityClientOptions.ExactOrigin(origin) && new Uri(origin).HostNameType == UriHostNameType.Dns;
}

internal sealed record RuntimeProfile(
    Guid CandidateId, string Workload, long Generation, bool Active, string Issuer, string Product, string ClientId,
    string RedirectUri, string LogoutUri, string EventEndpoint, string BackchannelLogoutUri, string[] Scopes,
    bool Invitations, bool EventConfirmation, Dictionary<string, string> Versions)
{
    internal IdentityClientOptions Validate(IdentityBindingTrust trust)
    {
        var origin = new Uri(RedirectUri).GetLeftPart(UriPartial.Authority);
        var references = new IdentityCredentialReferences
        {
            Redemption = "identity--code-redemption--" + ClientId,
            Status = "identity--status-query--" + Product,
            Signals = "identity--product-signal--" + Product,
            Delivery = "identity--event-delivery--" + Product,
            Invitations = Invitations ? "identity--product-invitation--" + ClientId : null
        };
        var options = new IdentityClientOptions
        {
            Product = Product,
            ClientId = ClientId,
            PublicOrigin = origin,
            ReceiverOrigin = trust.ReceiverOrigin,
            Issuer = Issuer,
            CallbackPath = trust.CallbackPath,
            LogoutReturnPath = trust.LogoutReturnPath,
            Scopes = Scopes,
            RequiredMethods = trust.RequiredMethods,
            CredentialReferences = references,
            BindingGeneration = Generation,
        };
        string?[] required = [references.Redemption, references.Status, references.Signals, references.Delivery, references.Invitations];
        if (CandidateId == Guid.Empty || Generation < 0 || Active != (Generation > 0) || Workload != trust.Workload
            || Issuer != trust.Issuer || options.Validate() is not null || !trust.PublicOrigins.Contains(origin, StringComparer.Ordinal)
            || RedirectUri != origin + trust.CallbackPath || LogoutUri != origin + trust.LogoutReturnPath
            || EventEndpoint != trust.ReceiverOrigin + trust.EventPath
            || BackchannelLogoutUri != trust.ReceiverOrigin + trust.BackchannelPath
            || EventConfirmation && !trust.AllowEventConfirmation
            || Invitations && !trust.AllowInvitations || Versions.Count != (Invitations ? 5 : 4)
            || required.OfType<string>().Any(name => !Versions.ContainsKey(name))
            || Versions.Values.Distinct(StringComparer.Ordinal).Count() != Versions.Count)
        {
            throw new IdentityClientException("invalid_response");
        }
        return options;
    }
}

public sealed class IdentityRuntimeConnection
{
    private sealed class Credentials(FrozenDictionary<string, string> secrets) : IIdentityCredentialSource
    {
        public ValueTask<string> GetAsync(string reference, CancellationToken cancellationToken) =>
            secrets.TryGetValue(reference, out var value) ? ValueTask.FromResult(value)
                : throw new IdentityClientException("invalid_client");
    }

    internal IdentityRuntimeConnection(RuntimeProfile profile, IdentityClientOptions options, Dictionary<string, string> secrets,
        IHttpClientFactory factory, IOptionsMonitor<IdentityClientOptions> policy, TimeProvider clock)
    {
        Profile = profile;
        Settings = Options.Create(options);
        Source = new Credentials(secrets.ToFrozenDictionary(StringComparer.Ordinal));
        var http = new IdentityHttp(factory, Settings);
        var discovery = new DiscoveryCache(http, Settings, clock);
        var tokens = new TokenValidation(Settings, policy, clock, new IdentityKeys(http, clock));
        var product = new ProductIdentityClient(http, Settings, Source, clock);
        Protocol = new IdentityProtocolClient(http, discovery, tokens, Settings, Source);
        Messages = new IdentityMessageValidator(tokens, Settings);
        ProductClient = product;
        Invitations = product;
    }

    internal RuntimeProfile Profile { get; }
    internal IOptions<IdentityClientOptions> Settings { get; }
    internal IIdentityCredentialSource Source { get; }
    public string ClientId => Profile.ClientId;
    public string Product => Profile.Product;
    public long Generation => Profile.Generation;
    public bool EventConfirmation => Profile.EventConfirmation;
    public string PublicOrigin => Settings.Value.PublicOrigin;
    public IIdentityProtocolClient Protocol { get; }
    public IProductIdentityClient ProductClient { get; }
    public IIdentityMessageValidator Messages { get; }
    public IInvitationClient Invitations { get; }
}

public sealed class IdentityRuntime(
    IdentityBindingTrust trust,
    IHttpClientFactory factory,
    IOptionsMonitor<IdentityClientOptions> policy,
    TimeProvider clock) : IDisposable
{
    private static readonly JsonSerializerOptions Strict = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private readonly SemaphoreSlim _gate = new(1, 1);
    private IdentityRuntimeConnection[] _active = [];
    private RuntimeProfile[] _profiles = [];
    private string? _etag;
    private DateTimeOffset _lastReceipt;

    public IReadOnlyList<IdentityRuntimeConnection> Active => Array.AsReadOnly(Volatile.Read(ref _active));

    public async Task RefreshAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            trust.Validate();
            using var client = factory.CreateClient("SankravBinding");
            using var request = new HttpRequestMessage(HttpMethod.Get, trust.Publisher + "/binding");
            if (_etag != null)
            {
                request.Headers.IfNoneMatch.ParseAdd(_etag);
            }
            using var response = await client.SendAsync(request, ct);
            if (response.StatusCode == HttpStatusCode.NotModified && _etag != null)
            {
                if (clock.GetUtcNow() - _lastReceipt >= TimeSpan.FromSeconds(10))
                {
                    await AcknowledgeAllAsync(client, _profiles, ct);
                }
                return;
            }
            var profiles = response.StatusCode switch
            {
                HttpStatusCode.NoContent => [],
                HttpStatusCode.OK => await response.Content.ReadFromJsonAsync<RuntimeProfile[]>(Strict, ct),
                _ => throw new IdentityClientException("unavailable")
            };
            if (profiles is null || profiles.Any(p => p == null) || profiles.Select(p => p.Product).Distinct().Count() > 1)
            {
                throw new IdentityClientException("invalid_response");
            }
            var prepared = new List<IdentityRuntimeConnection>();
            // A revoked active key must not prevent the owner from preparing its reviewed replacement.
            foreach (var pending in profiles.Where(p => !p.Active))
            {
                _ = pending.Validate(trust);
                await ResolveAsync(client, pending, ct);
                await AcknowledgeAsync(client, pending, null, ct);
            }
            foreach (var profile in profiles.Where(p => p.Active))
            {
                var settings = profile.Validate(trust);
                var previous = _active.FirstOrDefault(c => c.ClientId == profile.ClientId);
                if (previous != null && (previous.Generation > profile.Generation
                    || previous.Generation == profile.Generation && !SameProfile(profile, previous.Profile)))
                {
                    throw new IdentityClientException("stale_evidence");
                }
                var secrets = await ResolveAsync(client, profile, ct);
                prepared.Add(new IdentityRuntimeConnection(profile, settings, secrets, factory, policy, clock));
            }
            if (prepared.Select(p => p.ClientId).Distinct().Count() != prepared.Count)
            {
                throw new IdentityClientException("invalid_response");
            }
            Volatile.Write(ref _active, prepared.ToArray());
            _etag = null;
            await AcknowledgeAllAsync(client, profiles.Where(p => p.Active).ToArray(), ct);
            _profiles = profiles;
            _etag = response.Headers.ETag?.ToString();
        }
        finally
        {
            _gate.Release();
        }
    }

    private static bool SameProfile(RuntimeProfile left, RuntimeProfile right) =>
        left with { Versions = right.Versions, Scopes = right.Scopes, EventConfirmation = right.EventConfirmation } == right
        && left.Scopes.SequenceEqual(right.Scopes)
        && left.Versions.OrderBy(p => p.Key, StringComparer.Ordinal)
            .SequenceEqual(right.Versions.OrderBy(p => p.Key, StringComparer.Ordinal));

    private async Task<Dictionary<string, string>> ResolveAsync(HttpClient client, RuntimeProfile profile, CancellationToken ct)
    {
        var secrets = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, hash) in profile.Versions)
        {
            using var response = await client.GetAsync($"{trust.Publisher}/binding/{profile.CandidateId}/secrets/{name}", ct);
            var value = await response.Content.ReadAsStringAsync(ct);
            if (response.StatusCode != HttpStatusCode.OK || value.Length is < 32 or > 512 || value.Any(char.IsControl)
                || Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))) != hash)
            {
                throw new IdentityClientException("invalid_client");
            }
            secrets.Add(name, value);
        }
        return secrets;
    }

    private async Task AcknowledgeAllAsync(HttpClient client, RuntimeProfile[] profiles, CancellationToken ct)
    {
        foreach (var profile in profiles)
        {
            await AcknowledgeAsync(client, profile, null, ct);
        }
        _lastReceipt = clock.GetUtcNow();
    }

    public async Task ReportSmokeAsync(IdentityRuntimeConnection connection, bool passed, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (!Active.Any(p => p.Profile.CandidateId == connection.Profile.CandidateId && p.Generation == connection.Generation))
        {
            throw new IdentityClientException("stale_evidence");
        }
        using var client = factory.CreateClient("SankravBinding");
        await AcknowledgeAsync(client, connection.Profile, passed, ct);
    }

    private async Task AcknowledgeAsync(HttpClient client, RuntimeProfile profile, bool? smoke, CancellationToken ct)
    {
        var receipt = new { profile.Generation, profile.Versions, smoke };
        using var response = await client.PostAsJsonAsync($"{trust.Publisher}/binding/{profile.CandidateId}/ack", receipt, ct);
        if (response.StatusCode != HttpStatusCode.NoContent)
        {
            throw new IdentityClientException("unavailable");
        }
    }

    public void Dispose() => _gate.Dispose();
}
