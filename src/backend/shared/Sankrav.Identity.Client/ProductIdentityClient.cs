using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client;

internal sealed class ProductIdentityClient(
    IdentityHttp http, IOptions<IdentityClientOptions> options, IIdentityCredentialSource credentials, TimeProvider clock)
    : IProductIdentityClient, IInvitationClient
{
    public async Task<StatusCheck> CheckAsync(StatusRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Items is not { Length: >= 1 and <= Profile.StatusLimit } || request.Items.Any(x => !ValidBinding(x)))
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await PostAsync("/api/v1/status", request, ContractJson.Default.StatusRequest,
            options.Value.CredentialReferences.Status, 65_536, cancellationToken);
        var body = Read(response, ContractJson.Default.StatusResponse);
        var now = clock.GetUtcNow().ToUnixTimeSeconds();
        if (!long.TryParse(response.EvaluatedAt, NumberStyles.None, CultureInfo.InvariantCulture, out var evaluated)
            || evaluated <= 0 || evaluated > now + 60 || evaluated <= now - options.Value.StatusFreshnessSeconds
            || body.Items is null || body.Items.Length != request.Items.Length
            || body.Items.Any(item => !ValidStatus(item, evaluated)))
        {
            throw new IdentityClientException("invalid_response");
        }
        return new StatusCheck(body.Items, DateTimeOffset.FromUnixTimeSeconds(evaluated));
    }

    public async Task<Receipt> SignalAsync(Signal request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!TokenValidation.ValidText(request.Id) || !TokenValidation.ValidText(request.Sub)
            || !ValidSignal(request))
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await PostAsync("/api/v1/signals", request, ContractJson.Default.Signal,
            options.Value.CredentialReferences.Signals, 4096, cancellationToken);
        return ReadReceipt(response, request.Id);
    }

    public async Task<Receipt> TerminateAsync(Binding request, CancellationToken cancellationToken)
    {
        if (!ValidBinding(request))
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await PostAsync("/api/v1/sessions/terminate", request, ContractJson.Default.Binding,
            options.Value.CredentialReferences.Status, 4096, cancellationToken);
        return ReadReceipt(response, request.Sid);
    }

    public async Task<Snapshot> ReadSnapshotAsync(SnapshotRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.After < 0 || request.Limit is < 1 or > Profile.PageLimit)
        {
            throw new IdentityClientException("invalid_proof");
        }
        using var message = new HttpRequestMessage(HttpMethod.Get,
            http.Endpoint(FormattableString.Invariant($"/api/v1/snapshot?after={request.After}&limit={request.Limit}")));
        message.Headers.Add("X-Sankrav-Product", options.Value.Product);
        IdentityHttp.Bearer(message, await credentials.GetAsync(options.Value.CredentialReferences.Status, cancellationToken));
        var response = await http.SendAsync(message, 200_000, cancellationToken);
        var snapshot = Read(response, ContractJson.Default.Snapshot);
        ValidateSnapshot(request, snapshot);
        return snapshot;
    }

    public async Task ApplyReceiptAsync(ApplicationReceipt request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.ReceiptId == Guid.Empty || request.EventId == Guid.Empty || request.Position <= 0
            || request.AppliedAt > clock.GetUtcNow().AddSeconds(60) || request.Outcome != "applied")
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await PostAsync("/api/v2/event-applications", request, ContractJson.Default.ApplicationReceipt,
            options.Value.CredentialReferences.Signals, 2048, cancellationToken);
        if (response.Status != 204 || response.Body.Length != 0)
        {
            throw new IdentityClientException("invalid_response");
        }
    }

    public async Task<InvitationStatus> RegisterAsync(RegisterInvitation request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Offer?.IsValid() != true || !TokenValidation.ValidText(request.Email, 254)
            || request.ReturnKey != "join" || request.Expires <= clock.GetUtcNow())
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await SendInvitationAsync("register", request, ContractJson.Default.RegisterInvitation, ct);
        return ReadInvitation(response, request.Offer, null);
    }

    public async Task<InvitationStatus> CancelOfferAsync(InvitationReference offer, CancellationToken ct)
    {
        if (offer?.IsValid() != true)
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await SendInvitationAsync("cancel-offer", offer, ContractJson.Default.InvitationReference, ct);
        return Cancelled(ReadInvitation(response, offer, null));
    }

    public async Task<InvitationStatus> CancelAsync(InvitationLookup request, CancellationToken ct) =>
        Cancelled(await LookupAsync("cancel", request, ct));

    private static InvitationStatus Cancelled(InvitationStatus result) =>
        result.Delivery == "Cancelled" ? result : throw new IdentityClientException("invalid_response");

    public Task<InvitationStatus> StatusAsync(InvitationLookup request, CancellationToken ct) =>
        LookupAsync("status", request, ct);

    private async Task<InvitationStatus> LookupAsync(string action, InvitationLookup request, CancellationToken ct)
    {
        if (request?.IsValid() != true)
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await SendInvitationAsync(action, request, ContractJson.Default.InvitationLookup, ct);
        return ReadInvitation(response, request.Offer, request.ChallengeId);
    }

    private static InvitationStatus ReadInvitation(IdentityHttpResponse response, InvitationReference offer, Guid? expected)
    {
        var status = Read(response, ContractJson.Default.InvitationStatus);
        if (status.Offer != offer || status.ChallengeId == Guid.Empty || expected.HasValue && status.ChallengeId != expected
            || status.Delivery is not ("Queued" or "Submitted" or "Failed" or "Cancelled")
            || status.MaskedEmail is { } masked && (!TokenValidation.ValidText(masked, 254) || masked.Contains(' ')))
        {
            throw new IdentityClientException("invalid_response");
        }
        return status;
    }

    public async Task<InvitationEvidence> ResolveAsync(ResolveInvitation request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Handoff?.IsValid() != true || !TokenValidation.ValidText(request.Subject)
            || !TokenValidation.ValidText(request.Sid) || request.SecurityRevision <= 0)
        {
            throw new IdentityClientException("invalid_proof");
        }
        var response = await SendInvitationAsync("resolve", request, ContractJson.Default.ResolveInvitation, ct);
        var evidence = Read(response, ContractJson.Default.InvitationEvidence);
        var now = clock.GetUtcNow();
        if (evidence.Invitation != request.Handoff.Invitation || evidence.Issuer != options.Value.Issuer
            || evidence.Subject != request.Subject || evidence.Sid != request.Sid || evidence.SecurityRevision != request.SecurityRevision
            || evidence.ContactVersion < 0 || evidence.Expires <= now || evidence.Expires > now.AddMinutes(5))
        {
            throw new IdentityClientException("invalid_response");
        }
        return evidence;
    }

    private Task<IdentityHttpResponse> SendInvitationAsync<T>(string action, T request, JsonTypeInfo<T> type, CancellationToken ct)
    {
        var reference = options.Value.CredentialReferences.Invitations;
        if (reference != $"identity--product-invitation--{options.Value.ClientId}")
        {
            throw new IdentityClientException("invalid_client");
        }
        return PostAsync("/api/v1/invitations/" + action, request, type, reference, 4096, ct);
    }

    private async Task<IdentityHttpResponse> PostAsync<T>(string path, T body, JsonTypeInfo<T> jsonType,
        string reference, int maxBytes, CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(body, jsonType);
        if (bytes.Length > maxBytes)
        {
            throw new IdentityClientException("over_limit");
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, http.Endpoint(path))
        {
            Content = new ByteArrayContent(bytes),
        };
        if (path.StartsWith("/api/v1/invitations/", StringComparison.Ordinal))
        {
            request.Headers.Add("X-Sankrav-Client", options.Value.ClientId);
        }
        request.Headers.Add("X-Sankrav-Product", options.Value.Product);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        IdentityHttp.Bearer(request, await credentials.GetAsync(reference, ct));
        return await http.SendAsync(request, maxBytes, ct);
    }

    private static T Read<T>(IdentityHttpResponse response, JsonTypeInfo<T> jsonType)
    {
        try
        {
            using var json = IdentityHttp.Parse(response.Body);
            return json.RootElement.Deserialize(jsonType) ?? throw new IdentityClientException("invalid_response");
        }
        catch (JsonException)
        {
            throw new IdentityClientException("invalid_response");
        }
    }

    private static Receipt ReadReceipt(IdentityHttpResponse response, string expectedId)
    {
        var receipt = Read(response, ContractJson.Default.Receipt);
        if (receipt.Id != expectedId || !receipt.Committed)
        {
            throw new IdentityClientException("invalid_response");
        }
        return receipt;
    }

    private static bool ValidBinding(Binding? binding) => binding is not null
        && TokenValidation.ValidText(binding.Sub) && TokenValidation.ValidText(binding.Sid);

    private static bool ValidStatus(Status? item, long evaluated) =>
        item is not null && (item.Active
            ? item.Revision > 0 && item.ExpiresAt > evaluated && item.ContactVersion >= 0
            : item.Revision is null && item.ExpiresAt is null && item.ContactVersion is null);

    private static bool ValidSignal(Signal signal) => signal.Type switch
    {
        "LinkEstablished" or "ProtectedBusinessHistoryEstablished" or "ApplicationDisconnect" =>
            signal.CaseId is null && signal.Status is null,
        "ReviewStatus" => TokenValidation.ValidText(signal.CaseId) && signal.Status is "Ready" or "Blocked" or "Pending",
        _ => false,
    };

    private static void ValidateSnapshot(SnapshotRequest request, Snapshot snapshot)
    {
        if (snapshot.Items is null || snapshot.Items.Length > request.Limit)
        {
            throw new IdentityClientException("invalid_response");
        }
        var previous = request.After;
        foreach (var item in snapshot.Items)
        {
            if (item is null || item.Position <= previous || !TokenValidation.ValidText(item.Sub)
                || item.Revision <= 0 || item.ContactVersion < 0
                || (item.RevokedSid is not null && !TokenValidation.ValidText(item.RevokedSid)))
            {
                throw new IdentityClientException("invalid_response");
            }
            previous = item.Position;
        }
        if (snapshot.NextKey.HasValue && (snapshot.Items.Length != request.Limit || snapshot.NextKey.Value != previous))
        {
            throw new IdentityClientException("invalid_response");
        }
    }
}
