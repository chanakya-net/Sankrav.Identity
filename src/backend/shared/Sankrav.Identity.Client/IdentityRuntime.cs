using System.Collections.Frozen;
using System.Globalization;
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

    /// <summary>
    /// Refuses a proposed registration whose event confirmation is off, so its release stops before activation.
    /// Requires <see cref="AllowEventConfirmation"/>.
    /// </summary>
    public bool RequireEventConfirmation { get; init; }

    public bool AllowInvitations { get; init; }
    public string[] RequiredMethods { get; init; } = ["mfa"];

    internal void Validate()
    {
        if (!Origin(Issuer) || !Origin(Publisher) || !Origin(ReceiverOrigin) || PublicOrigins is not { Length: > 0 }
            || PublicOrigins.Any(o => !Origin(o) || o == ReceiverOrigin) || string.IsNullOrWhiteSpace(Workload)
            || !IdentityClientOptions.ValidPath(CallbackPath) || !IdentityClientOptions.ValidPath(LogoutReturnPath)
            || !IdentityClientOptions.ValidPath(EventPath) || !IdentityClientOptions.ValidPath(BackchannelPath)
            || CallbackPath == LogoutReturnPath || EventPath == BackchannelPath
            || RequireEventConfirmation && !AllowEventConfirmation)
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

    // An active registration stays loaded. Refusing it would stop sign-in and delay its corrected replacement.
    internal bool RefusedBy(IdentityBindingTrust trust) => !Active && !EventConfirmation && trust.RequireEventConfirmation;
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

    // Shorter than the 240 seconds after which Azure's proxy ends a silent request.
    private static readonly TimeSpan LongestWait = TimeSpan.FromSeconds(200);
    private static readonly TimeSpan RequestLimit = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan LongestPauseWithoutSettings = TimeSpan.FromMinutes(1);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IdentityRuntimeConnection[] _active = [];
    private RuntimeProfile[] _profiles = [];
    private string? _etag;
    private DateTimeOffset _lastReceipt;
    private bool _empty;
    private string? _rejected;
    private DateTimeOffset _retryAt;
    private int _rejections;
    private int _outages;

    public IReadOnlyList<IdentityRuntimeConnection> Active => Array.AsReadOnly(Volatile.Read(ref _active));

    /// <summary>Pause before the next refresh. It doubles while Publisher cannot be reached.</summary>
    internal TimeSpan NextDelay
    {
        get
        {
            if (_outages == 0)
            {
                return TimeSpan.FromSeconds(_rejected is null ? 2 : 10);
            }
            // Without settings nobody can sign in, so such a server notices sooner that Publisher is back.
            var pause = Backoff(_outages);
            return Active.Count == 0 && pause > LongestPauseWithoutSettings ? LongestPauseWithoutSettings : pause;
        }
    }

    private static TimeSpan Backoff(int failures) =>
        TimeSpan.FromSeconds(Math.Min(1800, 2 * Math.Pow(2, Math.Min(failures, 12) - 1)));

    /// <summary>Waits until Publisher has new settings, then applies them. The first call returns at once.</summary>
    public async Task RefreshAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        string? received = null;
        try
        {
            trust.Validate();
            using var client = factory.CreateClient("SankravBinding");
            // Settings that failed are read again only after a pause. Changed settings are read at once.
            var known = _rejected != null && clock.GetUtcNow() < _retryAt ? _rejected : _etag;
            using var response = await AskAsync(client, known, ct);
            if (response.StatusCode == HttpStatusCode.NotModified && known != null)
            {
                await KeepAsync(client, known, ct);
                return;
            }
            if (response.StatusCode == HttpStatusCode.OK)
            {
                received = response.Headers.ETag?.ToString();
            }
            await ApplyAsync(client, response, ct);
            _outages = 0;
            _rejections = 0;
            _rejected = null;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            Postpone(received);
            throw;
        }
        finally
        {
            _gate.Release();
        }
    }

    private void Postpone(string? received)
    {
        if (received is null)
        {
            _outages++;
            return;
        }
        _outages = 0;
        _rejections = received == _rejected ? _rejections + 1 : 1;
        _rejected = received;
        _retryAt = clock.GetUtcNow() + Backoff(_rejections);
    }

    private async Task<HttpResponseMessage> AskAsync(HttpClient client, string? known, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, trust.Publisher + "/binding");
        if (known != null)
        {
            request.Headers.IfNoneMatch.ParseAdd(known);
        }
        var wait = known == null && !_empty ? TimeSpan.Zero : LongestWait;
        if (known != null && known == _rejected && _retryAt - clock.GetUtcNow() < wait)
        {
            wait = _retryAt - clock.GetUtcNow();
        }
        if (wait >= TimeSpan.FromSeconds(1))
        {
            request.Headers.Add("Prefer", "wait=" + ((int)wait.TotalSeconds).ToString(CultureInfo.InvariantCulture));
        }
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(wait + RequestLimit);
        return await client.SendAsync(request, limit.Token);
    }

    private async Task KeepAsync(HttpClient client, string known, CancellationToken ct)
    {
        if (known != _etag)
        {
            _outages = 0;
            return;
        }
        if (clock.GetUtcNow() - _lastReceipt >= TimeSpan.FromSeconds(10))
        {
            await AcknowledgeAllAsync(client, _profiles, ct);
        }
        _outages = 0;
        _rejections = 0;
        _rejected = null;
    }

    private async Task ApplyAsync(HttpClient client, HttpResponseMessage response, CancellationToken ct)
    {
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
            if (pending.RefusedBy(trust))
            {
                // Without a receipt its release stops. Other registrations of this server must still load.
                continue;
            }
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
        _profiles = profiles.Where(p => !p.RefusedBy(trust)).ToArray();
        _etag = response.Headers.ETag?.ToString();
        _empty = profiles.Length == 0;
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
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(RequestLimit);
            using var response = await client.GetAsync(
                $"{trust.Publisher}/binding/{profile.CandidateId}/secrets/{name}", limit.Token);
            var value = await response.Content.ReadAsStringAsync(limit.Token);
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
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(RequestLimit);
        using var response = await client.PostAsJsonAsync(
            $"{trust.Publisher}/binding/{profile.CandidateId}/ack", receipt, limit.Token);
        if (response.StatusCode != HttpStatusCode.NoContent)
        {
            throw new IdentityClientException("unavailable");
        }
    }

    public void Dispose() => _gate.Dispose();
}
