using Sankrav.Identity.Application.Accounts;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Application.Features.Health;

namespace Sankrav.Identity.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddAccountOperations(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<AccountValidators>();
        services.AddScoped<IAccountOperations, ValidatedAccountOperations>();
        return services;
    }

    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddValidatorsFromAssembly(typeof(DependencyInjection).Assembly, includeInternalTypes: true);
        services.AddSingleton<ReadinessCache>();
        return services;
    }
}
