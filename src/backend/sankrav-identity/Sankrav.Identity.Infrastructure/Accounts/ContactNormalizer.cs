using System.Net.Mail;
using FluentValidation;
using Microsoft.Extensions.Options;
using PhoneNumbers;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Infrastructure.Delivery;

namespace Sankrav.Identity.Infrastructure.Accounts;

internal sealed class ContactInput(string? input)
{
    public string? Raw { get; } = input;
    public string Value => Raw!.Trim();
}

internal sealed class ContactInputValidator : AbstractValidator<ContactInput>
{
    public ContactInputValidator()
    {
        ClassLevelCascadeMode = CascadeMode.Stop;
        RuleFor(x => x.Raw).Cascade(CascadeMode.Stop)
            .NotEmpty()
            .MaximumLength(320)
            .Must(value => !value!.Any(char.IsControl));
        When(x => x.Value.Contains('@'), () =>
        {
            RuleFor(x => x.Value).EmailAddress().Must(value => !value.Any(char.IsWhiteSpace));
        }).Otherwise(() =>
        {
            RuleFor(x => x.Value).Length(7, 32)
                .Must(value => value.All(c => char.IsAsciiDigit(c) || "+- ()".Contains(c)));
        });
    }
}

internal sealed class ParsedContactValidator : AbstractValidator<Destination>
{
    public ParsedContactValidator(IOptions<DeliveryOptions> delivery)
    {
        When(x => x.Kind == "email", () =>
        {
            RuleFor(x => x.Normalized).MaximumLength(320);
            RuleFor(x => x.Original).Must(value => !delivery.Value.RestrictRecipientsToAllowList
                || DatabaseSinkOutboundMessageDispatcher.IsEmailDomainAllowed(value, delivery.Value.AllowedEmailDomains));
        }).Otherwise(() =>
        {
            RuleFor(x => x.Normalized).Must(value => !delivery.Value.RestrictRecipientsToAllowList
                || DatabaseSinkOutboundMessageDispatcher.IsSmsPrefixAllowed(value, delivery.Value.AllowedSmsPrefixes));
        });
    }
}

public sealed class ContactNormalizer(IOptions<AccountOptions> settings, IOptions<DeliveryOptions> delivery) : IContactNormalizer
{
    private readonly ContactInputValidator _input = new();
    private readonly ParsedContactValidator _parsed = new(delivery);

    public Destination? Parse(string? input)
    {
        var contact = new ContactInput(input);
        if (!_input.Validate(contact).IsValid)
        {
            return null;
        }

        var value = contact.Value;
        var result = value.Contains('@') ? ParseEmail(value) : ParsePhone(value);
        return result is not null && _parsed.Validate(result).IsValid ? result : null;
    }

    private Destination? ParseEmail(string value)
    {
        if (!MailAddress.TryCreate(value, out var address) || address.Address != value || !address.Host.Contains('.'))
        {
            return null;
        }

        var local = address.User.Normalize();
        var key = (settings.Value.FoldEmailCase ? local.ToUpperInvariant() : local) + "@" + address.Host.ToUpperInvariant();
        return new Destination("email", value, key);
    }

    private Destination? ParsePhone(string value)
    {
        try
        {
            var phones = PhoneNumberUtil.GetInstance();
            var number = phones.Parse(value, settings.Value.Region);
            return phones.IsValidNumber(number) && !number.HasExtension
                ? new Destination("phone", value, phones.Format(number, PhoneNumberFormat.E164))
                : null;
        }
        catch (NumberParseException)
        {
            return null;
        }
    }
}
