using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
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
        services.AddSingleton<ISubjectProvider, ImmutableSubjectProvider>();
        services.AddSingleton<ISessionProvider, MinimalSessionProvider>();
        services.AddSingleton<OidcClaimsBuilder>();
        services.AddOptions<PortalOptions>();
        services.AddSingleton<IPortalLocalizer, PortalLocalizer>();
        return services;
    }
}
