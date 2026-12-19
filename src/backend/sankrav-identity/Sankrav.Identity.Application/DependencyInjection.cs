using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Application.Features.Health;

namespace Sankrav.Identity.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddValidatorsFromAssembly(typeof(DependencyInjection).Assembly, includeInternalTypes: true);
        services.AddSingleton<ReadinessCache>();
        return services;
    }
}
