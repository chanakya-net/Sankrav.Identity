using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using OpenIddict.Server;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Oidc;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Host.Extensions;

public static class OpenIddictServerExtensions
{
    public static IServiceCollection AddIdentityAccountsAndOidc(
        this IServiceCollection services,
        Uri pinnedIssuer,
        IHostEnvironment environment,
        OidcServerOptions oidcOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(pinnedIssuer);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(oidcOptions);

        AddAspNetIdentityAndAuth(services);
        services.AddOptions<ProductServiceAuthenticationOptions>(ProductServiceAuthenticationHandler.SchemeName)
            .Configure<IConfiguration>((options, config) =>
                options.InvitationClients = config.GetSection("Invitations:Clients").Get<string[]>() ?? []);
        services.AddScoped<IUserStore<IdentityApplicationUser>, PasskeyLookup>();
        services.AddScoped<IPasskeyHandler<IdentityApplicationUser>, PasskeyHandler<IdentityApplicationUser>>();
        services.Configure<IdentityPasskeyOptions>(options =>
        {
            options.ServerDomain = pinnedIssuer.IdnHost;
            options.UserVerificationRequirement = "required";
            options.ResidentKeyRequirement = "required";
            options.AuthenticatorTimeout = TimeSpan.FromMinutes(2);
            options.ValidateOrigin = context => ValueTask.FromResult(!context.CrossOrigin && context.TopOrigin is null
                && string.Equals(context.Origin, pinnedIssuer.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal));
        });
        AddOpenIddictProtocol(services, pinnedIssuer, environment, oidcOptions);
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
        services.AddOptions<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(IdentityConstants.ApplicationScheme)
            .Configure<TimeProvider>((options, timeProvider) => options.TimeProvider = timeProvider);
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
                _ => { })
            .AddScheme<ProductServiceAuthenticationOptions, ProductServiceAuthenticationHandler>(
                ProductServiceAuthenticationHandler.SchemeName,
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
            })
            .AddPolicy(ProductServiceAuthenticationHandler.StatusPolicy, policy =>
            {
                policy.AddAuthenticationSchemes(ProductServiceAuthenticationHandler.SchemeName);
                policy.RequireAuthenticatedUser();
                policy.RequireClaim(
                    ProductServiceAuthenticationHandler.PurposeClaimType,
                    ProductServiceAuthenticationHandler.StatusPurposeValue);
            })
            .AddPolicy(ProductServiceAuthenticationHandler.InvitationPolicy, policy =>
            {
                policy.AddAuthenticationSchemes(ProductServiceAuthenticationHandler.SchemeName);
                policy.RequireAuthenticatedUser();
                policy.RequireClaim(ProductServiceAuthenticationHandler.InvitationClientClaim);
                policy.RequireClaim(
                    ProductServiceAuthenticationHandler.PurposeClaimType,
                    ProductServiceAuthenticationHandler.InvitationPurposeValue);
            })
            .AddPolicy(ProductServiceAuthenticationHandler.SignalPolicy, policy =>
            {
                policy.AddAuthenticationSchemes(ProductServiceAuthenticationHandler.SchemeName);
                policy.RequireAuthenticatedUser();
                policy.RequireClaim(
                    ProductServiceAuthenticationHandler.PurposeClaimType,
                    ProductServiceAuthenticationHandler.SignalPurposeValue);
            });
    }

    private static void AddOpenIddictProtocol(
        IServiceCollection services,
        Uri pinnedIssuer,
        IHostEnvironment environment,
        OidcServerOptions oidcOptions)
    {
        services.AddOpenIddict()
            .AddCore(options =>
            {
                options.UseEntityFrameworkCore()
                    .UseDbContext<IdentityDbContext>();

                options.ReplaceApplicationStore<OpenIddictEntityFrameworkCoreApplication, CachedOpenIddictApplicationStore>(
                    ServiceLifetime.Scoped);
                options.ReplaceApplicationManager<OpenIddictEntityFrameworkCoreApplication, SecretStoreApplicationManager>();
                options.ReplaceAuthorizationStore<OpenIddictEntityFrameworkCoreAuthorization, OidcAuthorizationStore>(
                    ServiceLifetime.Scoped);
                options.ReplaceTokenStore<OpenIddictEntityFrameworkCoreToken, OidcTokenStore>(
                    ServiceLifetime.Scoped);
            })
            .AddServer(options =>
            {
                options.SetIssuer(pinnedIssuer);
                options.SetAuthorizationEndpointUris("/connect/authorize")
                    .SetTokenEndpointUris("/connect/token")
                    .SetEndSessionEndpointUris("/connect/logout");

                options.AllowAuthorizationCodeFlow()
                    .RequireProofKeyForCodeExchange();

                options.SetAuthorizationCodeLifetime(
                    TimeSpan.FromSeconds(Math.Max(30, oidcOptions.AuthorizationCodeLifetimeSeconds)));
                options.SetIdentityTokenLifetime(
                    TimeSpan.FromSeconds(Math.Max(30, oidcOptions.IdTokenLifetimeSeconds)));
                options.SetAccessTokenLifetime(
                    TimeSpan.FromSeconds(Math.Max(30, oidcOptions.IdTokenLifetimeSeconds)));

                options.RegisterScopes(
                    OpenIddictConstants.Scopes.OpenId,
                    OpenIddictConstants.Scopes.Profile,
                    OpenIddictConstants.Scopes.Email,
                    OpenIddictConstants.Scopes.Phone);

                options.AddEventHandler(ValidateAuthorizeRequestHandler.Descriptor);
                options.AddEventHandler(ApplyAuthorizeErrorPageHandler.Descriptor);
                options.AddEventHandler(NormalizeAuthorizationIssuerHandler.Descriptor);
                options.AddEventHandler(ValidateTokenGrantHandler.Descriptor);
                options.AddEventHandler(ApplyTokenErrorEnvelopeHandler.Descriptor);
                options.AddEventHandler(SuppressNonCodeTokenStorageHandler.Descriptor);
                options.AddEventHandler(NormalizeIdentityTokenHandler.Descriptor);
                options.AddEventHandler(ValidateEndSessionHandler.Descriptor);
                options.AddEventHandler(ResolveEndSessionOriginHandler.Descriptor);
                options.AddEventHandler(ApplyEndSessionErrorPageHandler.Descriptor);

                var aspNetCore = options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough();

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
