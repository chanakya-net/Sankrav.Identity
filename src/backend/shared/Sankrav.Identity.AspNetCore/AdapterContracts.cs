using Microsoft.AspNetCore.Http;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.AspNetCore;

/// <summary>Persist only hashed handles and opaque data. Each transition must be atomic across replicas.</summary>
public interface IIdentityAttemptStore
{
    Task CreateAsync(string handleHash, string protectedAttempt, DateTimeOffset expires, CancellationToken ct);
    Task<string?> ClaimAsync(string handleHash, DateTimeOffset now, CancellationToken ct);
    Task<bool> StageAsync(string handleHash, string protectedEvidence, DateTimeOffset expires, CancellationToken ct);
    Task<string?> TakeAsync(string handleHash, DateTimeOffset now, CancellationToken ct);
    Task CancelAsync(string handleHash, CancellationToken ct);
}

public interface IIdentityCompletion
{
    Task<IResult> CompleteAsync(HttpContext context, IdentityResult verified, string returnPage, CancellationToken ct);
}

/// <summary>Optional. Receives only a bounded error after a validated callback and single-use tab proof.</summary>
public interface IIdentityFailureCompletion
{
    Task<IResult> CompleteFailureAsync(HttpContext context, string returnPage, string errorCode, CancellationToken ct);
}

/// <summary>Return true only after durable application or verified exact replay. False signals an integrity conflict.</summary>
public interface IIdentityInbox
{
    Task<bool> CommitAsync(Delivery delivery, CancellationToken ct);
    Task<bool> LogoutAsync(Logout logout, CancellationToken ct);
}

public sealed record IdentityWebRoutes(string[] ReturnPages, string CompletionPage, string ErrorPage);
public sealed record StartIdentity(string TabDigest, string ReturnPage, bool ForceFresh = false)
{
    public bool SharedDevice { get; init; }
    public bool RequireMfa { get; init; }
}
public sealed record CompleteIdentity(string TabSecret)
{
    public override string ToString() => nameof(CompleteIdentity);
}

public interface IIdentityInvitationCompletion
{
    Task<IResult> CompleteInvitationAsync(HttpContext context, IdentityResult verified, InvitationHandoff handoff, CancellationToken ct);
}

public sealed record StartInvitation(string TabDigest, string Handoff)
{
    public override string ToString() => nameof(StartInvitation);
}
