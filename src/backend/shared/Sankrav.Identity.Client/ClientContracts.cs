using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client;

public interface IIdentityCredentialSource
{
    ValueTask<string> GetAsync(string reference, CancellationToken cancellationToken);
}

public sealed record AuthorizationRequest(string State, string Nonce, string CodeVerifier, bool ForceFresh = false)
{
    public bool SharedDevice { get; init; }
    internal bool Invitation { get; init; }
    public bool RequireMfa { get; init; }
    public override string ToString() => nameof(AuthorizationRequest);
}

public sealed record CodeRedemption(string Code, string Nonce, string CodeVerifier, DateTimeOffset? MinimumAuthTimeUtc = null)
{
    internal bool Invitation { get; init; }
    public override string ToString() => nameof(CodeRedemption);
}

public sealed record StatusCheck(Status[] Items, DateTimeOffset EvaluatedAtUtc);

public interface IIdentityProtocolClient
{
    Task<Uri> CreateAuthorizationAsync(AuthorizationRequest request, CancellationToken cancellationToken);
    Task<IdentityResult> RedeemAsync(CodeRedemption request, CancellationToken cancellationToken);
}

public interface IIdentityMessageValidator
{
    Task<Delivery> ValidateEventsAsync(string compactJws, CancellationToken cancellationToken);
    Task<Logout> ValidateLogoutAsync(string compactJws, CancellationToken cancellationToken);
}

public interface IProductIdentityClient
{
    Task<StatusCheck> CheckAsync(StatusRequest request, CancellationToken cancellationToken);
    Task<Receipt> SignalAsync(Signal request, CancellationToken cancellationToken);
    Task<Receipt> TerminateAsync(Binding request, CancellationToken cancellationToken);
    Task<Snapshot> ReadSnapshotAsync(SnapshotRequest request, CancellationToken cancellationToken);
    Task ApplyReceiptAsync(ApplicationReceipt request, CancellationToken cancellationToken);
}

public sealed class IdentityClientException(string code, int? statusCode = null) : Exception("Identity protocol operation failed.")
{
    public string Code { get; } = code;
    public int? StatusCode { get; } = statusCode;
    public int? RetryAfterSeconds { get; init; }
}

public interface IInvitationClient
{
    Task<InvitationStatus> RegisterAsync(RegisterInvitation request, CancellationToken ct);
    Task<InvitationStatus> CancelOfferAsync(InvitationReference offer, CancellationToken ct);
    Task<InvitationStatus> CancelAsync(InvitationLookup request, CancellationToken ct);
    Task<InvitationStatus> StatusAsync(InvitationLookup request, CancellationToken ct);
    Task<InvitationEvidence> ResolveAsync(ResolveInvitation request, CancellationToken ct);
}
