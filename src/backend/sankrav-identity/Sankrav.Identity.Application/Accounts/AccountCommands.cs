using ErrorOr;

namespace Sankrav.Identity.Application.Accounts;

public interface IPasswordBlocklist
{
    bool Contains(string password);
}

public interface IContactNormalizer
{
    Destination? Parse(string? input);
}

public sealed record Destination(string Kind, string Original, string Normalized)
{
    public override string ToString() => Kind;
}

public sealed record SignInCommand(Destination? Address, string Password, RequestOrigin Origin, DateTimeOffset Now)
{
    public override string ToString() => nameof(SignInCommand);
}

public sealed record RequestProofCommand(ProofRequest Request, Destination? Address, DateTimeOffset Now);

public sealed record VerifyProofCommand(Proof Proof, RequestOrigin Origin, DateTimeOffset Now);

public sealed record ResetPasswordCommand(Proof Proof, string Password, RequestOrigin Origin, DateTimeOffset Now)
{
    public override string ToString() => nameof(ResetPasswordCommand);
}

public sealed record SetPasswordCommand(Authentication Recent, string Password, DateTimeOffset Now)
{
    public override string ToString() => nameof(SetPasswordCommand);
}

public sealed record ProtectAccountCommand(Guid Actor, DateTimeOffset Now);

public interface IAccountStore
{
    Task<ErrorOr<Authentication>> SignInAsync(SignInCommand command, CancellationToken token);
    Task<ErrorOr<Guid>> RequestAsync(RequestProofCommand command, CancellationToken token);
    Task<ErrorOr<Authentication>> VerifyAsync(VerifyProofCommand command, CancellationToken token);
    Task<ErrorOr<Success>> ResetAsync(ResetPasswordCommand command, CancellationToken token);
    Task<ErrorOr<Success>> SetPasswordAsync(SetPasswordCommand command, CancellationToken token);
    Task<ErrorOr<Success>> ProtectAsync(ProtectAccountCommand command, CancellationToken token);
}
