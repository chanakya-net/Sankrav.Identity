using ErrorOr;
using FluentValidation;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Application.Features.Delivery.Commands.SendNotification;

public sealed record SendEmailCommand(
    string Recipient,
    string Subject,
    string Body,
    string CorrelationId);

public sealed record SendSmsCommand(
    string Recipient,
    string Body,
    string CorrelationId);

public sealed class SendEmailCommandValidator : AbstractValidator<SendEmailCommand>
{
    public SendEmailCommandValidator()
    {
        RuleFor(x => x.Recipient).NotEmpty().MaximumLength(320);
        RuleFor(x => x.Subject).NotEmpty().MaximumLength(200);
        RuleFor(x => x.Body).NotEmpty().MaximumLength(16000);
    }
}

public sealed class SendSmsCommandValidator : AbstractValidator<SendSmsCommand>
{
    public SendSmsCommandValidator()
    {
        RuleFor(x => x.Recipient).NotEmpty().MaximumLength(32);
        RuleFor(x => x.Body).NotEmpty().MaximumLength(1000);
    }
}

public sealed class SendNotificationCommandHandler(
    IOutboundMessageDispatcher dispatcher,
    IFeatureSwitchRepository featureSwitches,
    TimeProvider clock)
{
    public async Task<ErrorOr<Guid>> HandleAsync(
        SendEmailCommand command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        var messageResult = DeliveryMessage.CreateEmail(
            command.Recipient,
            command.Subject,
            command.Body,
            command.CorrelationId,
            clock.GetUtcNow());

        if (messageResult.IsError)
        {
            return messageResult.Errors;
        }

        return await dispatcher.EnqueueEmailAsync(messageResult.Value, cancellationToken);
    }

    public async Task<ErrorOr<Guid>> HandleAsync(
        SendSmsCommand command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        var smsSwitch = await featureSwitches.FindByNameAsync(FeatureSwitch.SmsDelivery, cancellationToken);
        // Fail closed when the sms_delivery switch row is missing or disabled.
        if (smsSwitch is null || !smsSwitch.Enabled)
        {
            return Errors.Delivery.ChannelDisabled;
        }

        var messageResult = DeliveryMessage.CreateSms(
            command.Recipient,
            command.Body,
            command.CorrelationId,
            clock.GetUtcNow());

        if (messageResult.IsError)
        {
            return messageResult.Errors;
        }

        return await dispatcher.EnqueueSmsAsync(messageResult.Value, cancellationToken);
    }
}
