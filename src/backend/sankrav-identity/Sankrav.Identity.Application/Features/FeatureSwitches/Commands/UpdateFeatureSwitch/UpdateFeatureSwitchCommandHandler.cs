using ErrorOr;
using FluentValidation;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;

public sealed record UpdateFeatureSwitchCommand(
    string Name,
    bool Enabled,
    string Actor,
    string Reason);

public sealed record FeatureSwitchDto(
    string Name,
    bool Enabled,
    string Description,
    string UpdatedBy,
    DateTimeOffset UpdatedAtUtc);

public sealed class UpdateFeatureSwitchCommandValidator : AbstractValidator<UpdateFeatureSwitchCommand>
{
    public UpdateFeatureSwitchCommandValidator()
    {
        RuleFor(x => x.Name).NotEmpty().MaximumLength(100);
        RuleFor(x => x.Actor).NotEmpty().MaximumLength(120);
        RuleFor(x => x.Reason).NotEmpty().MaximumLength(300);
    }
}

public sealed class UpdateFeatureSwitchCommandHandler(
    IFeatureSwitchRepository repository,
    IUnitOfWork unitOfWork,
    TimeProvider clock)
{
    public async Task<ErrorOr<FeatureSwitchDto>> HandleAsync(
        UpdateFeatureSwitchCommand command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        var nowUtc = clock.GetUtcNow();

        var existing = await repository.FindByNameAsync(command.Name.Trim(), cancellationToken);
        if (existing is null)
        {
            return Errors.FeatureSwitch.NotFound;
        }

        if (existing.Name == FeatureSwitch.MfaCustomerMandatory && command.Enabled
            && !await repository.IsEnabledAsync(FeatureSwitch.MfaEnrollmentAvailable, cancellationToken))
        {
            return Errors.FeatureSwitch.DependencyUnmet;
        }

        if (existing.Name == FeatureSwitch.MfaEnrollmentAvailable && !command.Enabled
            && await repository.IsEnabledAsync(FeatureSwitch.MfaCustomerMandatory, cancellationToken))
        {
            return Errors.FeatureSwitch.DependencyUnmet;
        }

        var auditResult = existing.SetEnabled(command.Enabled, command.Actor, command.Reason, nowUtc);
        if (auditResult.IsError)
        {
            return auditResult.Errors;
        }

        await repository.AddAuditAsync(auditResult.Value, cancellationToken);
        try
        {
            await unitOfWork.SaveChangesAsync(cancellationToken);
        }
        catch (Exception ex) when (unitOfWork.IsConcurrencyConflict(ex))
        {
            return Errors.FeatureSwitch.Changed;
        }

        return new FeatureSwitchDto(
            existing.Name,
            existing.Enabled,
            existing.Description,
            existing.UpdatedBy,
            existing.UpdatedAtUtc);
    }
}
