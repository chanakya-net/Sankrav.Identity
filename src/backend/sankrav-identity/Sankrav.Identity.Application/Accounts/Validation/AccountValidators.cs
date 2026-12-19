using FluentValidation;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Application.Accounts.Validation;

internal static class AccountRules
{
    internal static void RequireOrigin<T>(this IRuleBuilder<T, RequestOrigin> rule) =>
        rule.Must(origin => origin is { Client.Length: > 0 and <= 128, Network.Length: > 0 and <= 128 }
            && !string.IsNullOrWhiteSpace(origin.Client) && !string.IsNullOrWhiteSpace(origin.Network));

    internal static void RequireNewPassword<T>(
        this IRuleBuilder<T, string?> rule,
        AccountOptions options,
        IPasswordBlocklist blocklist) =>
        rule.Must(value => value is { Length: <= 1024 }
                && value.EnumerateRunes().Count() >= options.MinimumLength
                && !blocklist.Contains(value))
            .WithState(_ => Errors.Account.Policy);

    internal static bool Fresh(Authentication? auth, DateTimeOffset now, int seconds) =>
        auth is { Method: "password" or "Phone", Revision: > 0 } && auth.Actor != Guid.Empty
        && auth.At <= now && auth.At >= now.AddSeconds(-seconds);

    internal static bool Code(string? value) => value is { Length: 6 } && value.All(char.IsAsciiDigit);
    internal static bool Link(string? value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
}

internal sealed class SignInCommandValidator : AbstractValidator<SignInCommand>
{
    public SignInCommandValidator()
    {
        RuleFor(x => x.Address).NotNull();
        RuleFor(x => x.Password).NotNull().Length(1, 1024);
        RuleFor(x => x.Origin).RequireOrigin();
    }
}

internal sealed class RequestProofCommandValidator : AbstractValidator<RequestProofCommand>
{
    public RequestProofCommandValidator(IOptions<AccountOptions> settings, IPasswordBlocklist blocklist)
    {
        var options = settings.Value;
        ClassLevelCascadeMode = CascadeMode.Stop;
        RuleFor(x => x.Request.Purpose).IsInEnum();
        RuleFor(x => x.Request.Origin).RequireOrigin();
        RuleFor(x => x.Address).NotNull();
        RuleFor(x => x.Address!.Kind).Equal("email").When(_ => !options.SmsEnabled);
        RuleFor(x => x.Request.Recent).Null().Unless(x => x.Request.Purpose == ProofPurpose.Change);
        RuleFor(x => x.Request.Registration).Null()
            .When(x => x.Request.Purpose is ProofPurpose.Reset or ProofPurpose.Change);
        RuleFor(x => x.Request.Password).Null().Unless(x => x.Request.Purpose == ProofPurpose.Enrollment);
        When(x => x.Request.Registration is not null, () =>
        {
            RuleFor(x => x.Request.Registration!.Name).NotEmpty().MaximumLength(200);
            RuleFor(x => x.Request.Registration!.Language).NotEmpty().MaximumLength(32);
            RuleFor(x => x.Request.Registration!.Accepted).Equal(true);
        });
        When(x => x.Request.Purpose == ProofPurpose.Enrollment, () =>
        {
            RuleFor(x => x.Address!.Kind).Equal("email");
            RuleFor(x => x.Request.Registration).NotNull();
            RuleFor(x => x.Request.Password).RequireNewPassword(options, blocklist);
        });
        RuleFor(x => x.Address!.Kind).Equal("phone").When(x => x.Request.Purpose == ProofPurpose.Phone);
        RuleFor(x => x).Must(x => AccountRules.Fresh(x.Request.Recent, x.Now, options.RecentSeconds))
            .When(x => x.Request.Purpose == ProofPurpose.Change)
            .WithState(_ => Errors.Account.Recent);
    }
}

internal sealed class VerifyProofCommandValidator : AbstractValidator<VerifyProofCommand>
{
    public VerifyProofCommandValidator(IOptions<AccountOptions> settings)
    {
        var options = settings.Value;
        ClassLevelCascadeMode = CascadeMode.Stop;
        RuleFor(x => x.Origin).RequireOrigin();
        RuleFor(x => x.Proof.Id).NotEmpty();
        RuleFor(x => x.Proof).Must(proof => proof.Purpose switch
        {
            ProofPurpose.Enrollment => AccountRules.Code(proof.Value) || AccountRules.Link(proof.Value),
            ProofPurpose.Phone => options.SmsEnabled && AccountRules.Code(proof.Value),
            ProofPurpose.Change => AccountRules.Code(proof.Value),
            _ => false,
        });
        RuleFor(x => x).Must(x => AccountRules.Fresh(x.Proof.Recent, x.Now, options.RecentSeconds))
            .When(x => x.Proof.Purpose == ProofPurpose.Change);
    }
}

internal sealed class ResetPasswordCommandValidator : AbstractValidator<ResetPasswordCommand>
{
    public ResetPasswordCommandValidator(IOptions<AccountOptions> settings, IPasswordBlocklist blocklist)
    {
        ClassLevelCascadeMode = CascadeMode.Stop;
        RuleFor(x => x.Origin).RequireOrigin();
        RuleFor(x => x.Proof.Id).NotEmpty();
        RuleFor(x => x.Proof.Purpose).Equal(ProofPurpose.Reset);
        RuleFor(x => x.Proof.Value).Must(AccountRules.Link);
        RuleFor(x => x.Password).RequireNewPassword(settings.Value, blocklist);
    }
}

internal sealed class SetPasswordCommandValidator : AbstractValidator<SetPasswordCommand>
{
    public SetPasswordCommandValidator(IOptions<AccountOptions> settings, IPasswordBlocklist blocklist)
    {
        ClassLevelCascadeMode = CascadeMode.Stop;
        RuleFor(x => x).Must(x => AccountRules.Fresh(x.Recent, x.Now, settings.Value.RecentSeconds))
            .WithState(_ => Errors.Account.Recent);
        RuleFor(x => x.Password).RequireNewPassword(settings.Value, blocklist);
    }
}

internal sealed class ProtectAccountCommandValidator : AbstractValidator<ProtectAccountCommand>
{
    public ProtectAccountCommandValidator() => RuleFor(x => x.Actor).NotEmpty();
}
