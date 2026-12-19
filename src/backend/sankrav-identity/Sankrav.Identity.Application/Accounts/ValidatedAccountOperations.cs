using ErrorOr;
using FluentValidation;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Application.Accounts;

internal sealed record AccountValidators(
    IValidator<SignInCommand> SignIn,
    IValidator<RequestProofCommand> Issue,
    IValidator<VerifyProofCommand> Verify,
    IValidator<ResetPasswordCommand> Reset,
    IValidator<SetPasswordCommand> Password,
    IValidator<ProtectAccountCommand> Protection);

internal sealed class ValidatedAccountOperations(
    IAccountStore store,
    IContactNormalizer normalizer,
    AccountValidators validators,
    TimeProvider clock) : IAccountOperations
{
    public Task<ErrorOr<Authentication>> SignInAsync(
        string identifier,
        string password,
        RequestOrigin origin,
        CancellationToken token) =>
        RunAsync(
            new SignInCommand(normalizer.Parse(identifier), password, origin, clock.GetUtcNow()),
            validators.SignIn,
            store.SignInAsync,
            token,
            Errors.Account.Invalid);

    public Task<ErrorOr<Guid>> RequestAsync(ProofRequest request, CancellationToken token) =>
        RunAsync(
            new RequestProofCommand(request, normalizer.Parse(request.Destination), clock.GetUtcNow()),
            validators.Issue,
            store.RequestAsync,
            token);

    public Task<ErrorOr<Authentication>> VerifyAsync(Proof proof, RequestOrigin origin, CancellationToken token) =>
        RunAsync(new VerifyProofCommand(proof, origin, clock.GetUtcNow()), validators.Verify, store.VerifyAsync, token);

    public Task<ErrorOr<Success>> ResetAsync(Proof proof, string password, RequestOrigin origin, CancellationToken token) =>
        RunAsync(new ResetPasswordCommand(proof, password, origin, clock.GetUtcNow()), validators.Reset, store.ResetAsync, token);

    public Task<ErrorOr<Success>> SetPasswordAsync(Authentication recent, string password, CancellationToken token) =>
        RunAsync(new SetPasswordCommand(recent, password, clock.GetUtcNow()), validators.Password, store.SetPasswordAsync, token);

    public Task<ErrorOr<Success>> ProtectAsync(Guid actor, CancellationToken token) =>
        RunAsync(new ProtectAccountCommand(actor, clock.GetUtcNow()), validators.Protection, store.ProtectAsync, token);

    private static async Task<ErrorOr<TResult>> RunAsync<TCommand, TResult>(
        TCommand command,
        IValidator<TCommand> validator,
        Func<TCommand, CancellationToken, Task<ErrorOr<TResult>>> execute,
        CancellationToken token,
        Error? fallback = null)
    {
        var validation = await validator.ValidateAsync(command, token);
        if (!validation.IsValid)
        {
            // Never send attempted values or interpolated validation messages to callers or logs.
            return validation.Errors[0].CustomState is Error error ? error : fallback ?? Errors.Account.Restart;
        }

        return await execute(command, token);
    }
}
