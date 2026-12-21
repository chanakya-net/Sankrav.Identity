using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Sankrav.Identity.Client;

public static class IdentityClientRegistration
{
    public static IServiceCollection AddSankravIdentityClient(this IServiceCollection services, IConfiguration section)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(section);
        // Configuration binding normally appends to array defaults. Explicit lists must replace those defaults.
        services.AddOptions<IdentityClientOptions>().Bind(section).Configure(options =>
        {
            options.Scopes = section.GetSection(nameof(options.Scopes)).Get<string[]>() ?? options.Scopes;
            options.RequiredMethods = section.GetSection(nameof(options.RequiredMethods)).Get<string[]>() ?? options.RequiredMethods;
        })
            .Validate(x => x.Validate() is null, "Invalid Sankrav Identity client deployment configuration.").ValidateOnStart();
        services.AddHttpClient(IdentityHttp.Name).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseDefaultCredentials = false,
        });
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IdentityHttp>();
        services.TryAddSingleton<DiscoveryCache>();
        services.TryAddSingleton<IdentityKeys>();
        services.TryAddSingleton<TokenValidation>();
        services.TryAddSingleton<IIdentityMessageValidator, IdentityMessageValidator>();
        services.TryAddScoped<IIdentityProtocolClient, IdentityProtocolClient>();
        services.TryAddScoped<IProductIdentityClient, ProductIdentityClient>();
        services.TryAddScoped<IInvitationClient, ProductIdentityClient>();
        return services;
    }
}
