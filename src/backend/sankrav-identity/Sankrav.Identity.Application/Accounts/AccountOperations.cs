using ErrorOr;

namespace Sankrav.Identity.Application.Accounts;

public enum ProofPurpose
{
    Enrollment,
    Phone,
    Reset,
    Change,
}

public sealed record RequestOrigin(string Client, string Network);

public sealed record Registration(string Name, string Language, bool Accepted);

public sealed record Authentication(
    Guid Actor,
    long Revision,
    string Method,
    DateTimeOffset At,
    bool RequiresSecondFactor = false,
    string? SessionId = null,
    string? Language = null);

public sealed record ProofRequest(
    ProofPurpose Purpose,
    string Destination,
    RequestOrigin Origin,
    Registration? Registration = null,
    string? Password = null,
    Authentication? Recent = null)
{
    public string? BrowserBinding { get; init; }
    public override string ToString() => Purpose.ToString();
}

public sealed record Proof(Guid Id, ProofPurpose Purpose, string Value, Authentication? Recent = null)
{
    public static string Scope(ProofPurpose purpose, Guid id, string? binding) =>
        purpose == ProofPurpose.Enrollment && binding is not null ? $"Enrollment:{id:N}:{binding}" : $"{purpose}:{id:N}";

    public string? BrowserBinding { get; init; }
    public override string ToString() => Purpose.ToString();
}

public interface IAccountOperations
{
    Task<ErrorOr<Guid>> RequestAsync(ProofRequest request, CancellationToken token);
    Task<ErrorOr<Authentication>> VerifyAsync(Proof proof, RequestOrigin origin, CancellationToken token);
    Task<ErrorOr<Authentication>> SignInAsync(string identifier, string password, RequestOrigin origin, CancellationToken token);
    Task<ErrorOr<Success>> ResetAsync(Proof proof, string password, RequestOrigin origin, CancellationToken token);
    Task<ErrorOr<Success>> SetPasswordAsync(Authentication recent, string password, CancellationToken token);
    Task<ErrorOr<Success>> ProtectAsync(Guid actor, CancellationToken token);
}
