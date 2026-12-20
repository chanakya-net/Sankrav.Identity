using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Application.Oidc;

namespace Sankrav.Identity.Infrastructure.Oidc;

internal static class OidcInfrastructureExtensions
{
    public static IServiceCollection AddOidcInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.AddOptions<OidcServerOptions>().Bind(configuration.GetSection(OidcServerOptions.SectionName));
        services.AddHttpContextAccessor();
        services.AddSingleton<Func<Npgsql.NpgsqlDataSource>>(sp => sp.GetRequiredService<Npgsql.NpgsqlDataSource>);
        services.AddSingleton<ClientRegistryCache>();
        services.AddSingleton<IClientRegistryReader>(sp => sp.GetRequiredService<ClientRegistryCache>());
        services.AddSingleton<IClientRegistryAdmin>(sp => sp.GetRequiredService<ClientRegistryCache>());
        services.AddSingleton<ClientSecretCache>();
        services.AddSingleton<SigningKeyManager>();
        services.AddSingleton<ISigningKeyManager>(sp => sp.GetRequiredService<SigningKeyManager>());
        services.AddSingleton<RegistryNotificationHub>();
        services.AddSingleton<IOidcTokenPruner, OidcTokenPruner>();
        services.AddScoped<OidcRequestStoreContext>();
        services.AddScoped<OidcRequestClientRegistry>();
        services.AddHostedService<OidcProtocolPruningHostedService>();
        services.AddHostedService<ClientRegistryNotificationListener>();
        return services;
    }
}
