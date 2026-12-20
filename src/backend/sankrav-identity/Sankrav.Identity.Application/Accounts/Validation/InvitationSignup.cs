using FluentValidation;
using Microsoft.Extensions.Options;

namespace Sankrav.Identity.Application.Accounts.Validation;

public sealed record InvitationSignup(Registration Registration, string Password)
{
    public override string ToString() => nameof(InvitationSignup);
}

internal sealed class InvitationSignupValidator : AbstractValidator<InvitationSignup>
{
    public InvitationSignupValidator(IOptions<AccountOptions> settings, IPasswordBlocklist blocklist)
    {
        ClassLevelCascadeMode = CascadeMode.Stop;
        RuleFor(x => x.Registration.Name).NotEmpty().MaximumLength(200).Must(value => !value.Any(char.IsControl));
        RuleFor(x => x.Registration.Language).NotEmpty().MaximumLength(32);
        RuleFor(x => x.Registration.Accepted).Equal(true);
        RuleFor(x => x.Password).RequireNewPassword(settings.Value, blocklist);
    }
}
