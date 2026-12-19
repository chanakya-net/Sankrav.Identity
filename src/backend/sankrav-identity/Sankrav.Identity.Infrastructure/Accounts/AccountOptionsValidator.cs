using FluentValidation;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;

namespace Sankrav.Identity.Infrastructure.Accounts;

internal sealed class AccountOptionsValidator : AbstractValidator<AccountOptions>, IValidateOptions<AccountOptions>
{
    public AccountOptionsValidator()
    {
        RuleFor(x => x.MinimumLength).InclusiveBetween(8, 64);
        RuleFor(x => x.LockoutAttempts).GreaterThan(0);
        RuleFor(x => x.LockoutMinutes).InclusiveBetween(1, 1440);
        RuleFor(x => x.CodeSeconds).GreaterThan(0);
        RuleFor(x => x.Attempts).GreaterThan(0);
        RuleFor(x => x.CooldownSeconds).GreaterThan(0);
        RuleFor(x => x.HourlySends).GreaterThan(0);
        RuleFor(x => x.LinkHours).InclusiveBetween(1, 168);
        RuleFor(x => x.ResetMinutes).GreaterThan(0);
        RuleFor(x => x.RecentSeconds).GreaterThan(0);
        RuleFor(x => x.NetworkPerMinute).GreaterThan(0);
        RuleFor(x => x.ClientPerMinute).GreaterThan(0);
        RuleFor(x => x.AccountPerMinute).GreaterThan(0);
        RuleFor(x => x.SmsPerDay).GreaterThanOrEqualTo(0);
        RuleFor(x => x.HashConcurrency).InclusiveBetween(1, 64);
        RuleFor(x => x.HashQueue).InclusiveBetween(0, 256);
        RuleFor(x => x.LinkPort).InclusiveBetween(1, 65535);
        RuleFor(x => x.Region).NotEmpty().Length(2);
    }

    public ValidateOptionsResult Validate(string? name, AccountOptions options)
    {
        var result = Validate(options);
        return result.IsValid
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(result.Errors.Select(e => $"Invalid Accounts:{e.PropertyName}"));
    }
}
