using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;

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
                if (!environment.IsProduction())
                {
                    aspNetCore.DisableTransportSecurityRequirement();
                }
            });
    }

    private static void AddSecretStoreSigningAndEncryption(IServiceCollection services)
    {
        services.AddOptions<OpenIddictServerOptions>()
            .Configure<SecretStoreKeyMaterialProvider, IOptions<SecretStoreOptions>, KeyMaterialHealthProbe>(
                ConfigureServerCredentials);
    }

    private static void ConfigureServerCredentials(
        OpenIddictServerOptions serverOptions,
        SecretStoreKeyMaterialProvider keyProvider,
        IOptions<SecretStoreOptions> secretOpts,
        KeyMaterialHealthProbe keyMaterialProbe)
    {
        // Discovery is served exclusively by CachedDiscoveryDocumentService (0 DB queries, pinned issuer).
        serverOptions.ConfigurationEndpointUris.Clear();

        var settings = secretOpts.Value;
        var signingKey = keyProvider.LoadSigningKeyAsync(
            settings.ActiveSigningKeyId,
            CancellationToken.None).GetAwaiter().GetResult();
        var encryptionKey = keyProvider.LoadEncryptionKeyAsync(
            settings.ActiveEncryptionKeyId,
            CancellationToken.None).GetAwaiter().GetResult();

        if (signingKey.IsError || encryptionKey.IsError)
        {
            keyMaterialProbe.MarkUnhealthy();
            return;
        }

        serverOptions.SigningCredentials.Add(
            new SigningCredentials(signingKey.Value, SecurityAlgorithms.RsaSha256));

        foreach (var extraKeyId in settings.ValidationSigningKeyIds)
        {
            var extraKey = keyProvider.LoadSigningKeyAsync(
                extraKeyId,
                CancellationToken.None).GetAwaiter().GetResult();
            if (!extraKey.IsError)
            {
                serverOptions.SigningCredentials.Add(
                    new SigningCredentials(extraKey.Value, SecurityAlgorithms.RsaSha256));
            }
        }

        serverOptions.EncryptionCredentials.Add(
            new EncryptingCredentials(
                encryptionKey.Value,
                SecurityAlgorithms.Aes256KW,
                SecurityAlgorithms.Aes256CbcHmacSha512));
        keyMaterialProbe.MarkHealthy();
    }
}
