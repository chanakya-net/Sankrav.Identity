using ErrorOr;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;

namespace Sankrav.Identity.Application.Features.FeatureSwitches.Queries.ListFeatureSwitches;

public sealed record ListFeatureSwitchesQuery;

public sealed class ListFeatureSwitchesQueryHandler(IFeatureSwitchRepository repository)
{
    public async Task<ErrorOr<IReadOnlyList<FeatureSwitchDto>>> HandleAsync(
        ListFeatureSwitchesQuery query,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        var switches = await repository.ListAsync(cancellationToken);
        var result = switches
            .Select(item => new FeatureSwitchDto(
                item.Name,
                item.Enabled,
                item.Description,
                item.UpdatedBy,
                item.UpdatedAtUtc))
            .ToList();

        return result;
    }
}
