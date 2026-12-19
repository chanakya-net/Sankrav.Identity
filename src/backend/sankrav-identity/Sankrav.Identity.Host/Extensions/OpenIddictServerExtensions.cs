using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Host.Extensions;

public static class OpenIddictServerExtensions
{
    public static IServiceCollection AddIdentityAccountsAndOidc(
        this IServiceCollection services,
        Uri pinnedIssuer,
        IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(pinnedIssuer);
        ArgumentNullException.ThrowIfNull(environment);

        AddAspNetIdentityAndAuth(services);
        AddOpenIddictProtocol(services, pinnedIssuer, environment);
        AddSecretStoreSigningAndEncryption(services);
        return services;
    }

    private static void AddAspNetIdentityAndAuth(IServiceCollection services)
    {
        services.AddIdentityCore<IdentityApplicationUser>(options =>
            {
                options.Password.RequiredLength = 8;
                options.Password.RequireDigit = false;
                options.Password.RequireLowercase = false;
                options.Password.RequireUppercase = false;
                options.Password.RequireNonAlphanumeric = false;
                options.Lockout.MaxFailedAccessAttempts = 5;
                options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(5);
                options.User.RequireUniqueEmail = false;
            })
            .AddRoles<IdentityRole<Guid>>()
            .AddEntityFrameworkStores<IdentityDbContext>()
            .AddDefaultTokenProviders();

        services.AddScoped<AccountCookie>();
        services.AddAuthentication(IdentityConstants.ApplicationScheme)
            .AddCookie(IdentityConstants.ApplicationScheme, options =>
            {
                options.Cookie.Name = "__Host-sankrav-id";
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.Path = "/";
                options.Cookie.Domain = null;
                options.EventsType = typeof(AccountCookie);
                options.SlidingExpiration = false;
                options.ExpireTimeSpan = TimeSpan.FromHours(12);
            })
            .AddScheme<InternalServiceAuthenticationOptions, InternalServiceAuthenticationHandler>(
                InternalServiceAuthenticationHandler.SchemeName,
                _ => { });

        services.AddAuthorizationBuilder()
            .AddPolicy(InternalServiceAuthenticationHandler.PlatformAdminPolicy, policy =>
            {
                policy.AddAuthenticationSchemes(InternalServiceAuthenticationHandler.SchemeName);
                policy.RequireAuthenticatedUser();
                policy.RequireClaim("internal_scope", InternalServiceAuthenticationHandler.PlatformAdminScope);
            })
            .AddPolicy(InternalServiceAuthenticationHandler.TestSinkPolicy, policy =>
            {
                policy.AddAuthenticationSchemes(InternalServiceAuthenticationHandler.SchemeName);
                policy.RequireAuthenticatedUser();
                policy.RequireClaim("internal_scope", InternalServiceAuthenticationHandler.TestSinkScope);
            });
    }

    private static void AddOpenIddictProtocol(
        IServiceCollection services,
        Uri pinnedIssuer,
        IHostEnvironment environment)
    {
        services.AddOpenIddict()
            .AddCore(options =>
            {
                options.UseEntityFrameworkCore()
                    .UseDbContext<IdentityDbContext>();
            })
            .AddServer(options =>
            {
                options.SetIssuer(pinnedIssuer);
                options.SetAuthorizationEndpointUris("/connect/authorize")
                    .SetTokenEndpointUris("/connect/token")
                    .SetJsonWebKeySetEndpointUris("/.well-known/jwks");

                options.AllowAuthorizationCodeFlow()
                    .RequireProofKeyForCodeExchange();

                options.RegisterScopes(
                    OpenIddictConstants.Scopes.OpenId,
                    OpenIddictConstants.Scopes.Profile,
                    OpenIddictConstants.Scopes.Email,
                    OpenIddictConstants.Scopes.Phone);

                var aspNetCore = options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough();

                // Enforce TLS in Production (restored by ForwardedHeaders from trusted ingress).
                if (environment.IsDevelopment() || environment.IsEnvironment("Local") || environment.IsEnvironment("Testing"))
                {
                    aspNetCore.DisableTransportSecurityRequirement();
                }
            });
    }

    private static void AddSecretStoreSigningAndEncryption(IServiceCollection services)
    {
        services.AddSingleton<Services.ServerCredentials>();
        services.AddOptions<OpenIddictServerOptions>()
            .Configure<Services.ServerCredentials>((options, credentials) => credentials.Configure(options));
    }
}
