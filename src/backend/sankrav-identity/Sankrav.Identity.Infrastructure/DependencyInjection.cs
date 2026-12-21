using Sankrav.Identity.Application;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Oidc;
using Sankrav.Identity.Infrastructure.Portal;
using Sankrav.Identity.Application.Accounts;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Delivery;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.PublicErrors;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment,
        DatabaseRoleKind roleKind)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        var platformOptions = BindAndValidateOptions(services, configuration);
        RegisterPersistence(services, platformOptions, roleKind);
        services.AddSingleton<AccountSecrets>();
        services.AddOptions<AccountOptions>().Bind(configuration.GetSection("Accounts")).ValidateOnStart();
        services.AddOptions<PortalOptions>().Bind(configuration.GetSection(PortalOptions.SectionName));
        services.AddSingleton<IValidateOptions<AccountOptions>, AccountOptionsValidator>();
        services.AddSingleton<PasswordPolicy>();
        services.AddSingleton<IPasswordBlocklist>(sp => sp.GetRequiredService<PasswordPolicy>());
        if (roleKind == DatabaseRoleKind.HostRuntime)
        {
            services.AddAccountOperations();
            services.AddHostedService<AccountCleanup>();
            services.AddSingleton<ContactNormalizer>();
            services.AddSingleton<ContactReview>();
            services.AddSingleton<IContactNormalizer>(sp => sp.GetRequiredService<ContactNormalizer>());
            services.AddSingleton<AccountLimits>();
            services.AddSingleton<CredentialWriter>();
            services.AddScoped<ProofIssuer>();
            services.AddScoped<InvitationRegistration>();
            services.AddScoped<Invitations.InvitationRepository>();
            services.AddScoped<Invitations.InvitationJourney>();
            services.AddScoped<Application.Invitations.IProductInvitationService, Invitations.ProductInvitationService>();
            services.AddScoped<IAccountStore, AccountStore>();
            services.AddScoped<IPortalOperations, PortalStore>();
            services.AddScoped<IMfaOperations, MfaStore>();
            services.AddScoped<ISessionService, ProviderSessionStore>();
            services.AddOidcInfrastructure(configuration);
        }

        services.AddEventsInfrastructure(configuration, roleKind);
        RegisterSecretsAndDataProtection(services, environment, roleKind);
        RegisterDeliveryAndObservability(services, environment, platformOptions);

        return services;
    }

    private static IdentityPlatformOptions BindAndValidateOptions(
        IServiceCollection services,
        IConfiguration configuration)
    {
        services.AddOptions<IdentityPlatformOptions>()
            .Bind(configuration.GetSection(IdentityPlatformOptions.SectionName))
            .ValidateOnStart();
        services.AddSingleton<IValidateOptions<IdentityPlatformOptions>, IdentityPlatformOptionsValidator>();

        services.AddOptions<SecretStoreOptions>()
            .Bind(configuration.GetSection(SecretStoreOptions.SectionName))
            .ValidateOnStart();
        services.AddSingleton<IValidateOptions<SecretStoreOptions>, SecretStoreOptionsValidator>();

        services.AddOptions<DeliveryOptions>()
            .Bind(configuration.GetSection(DeliveryOptions.SectionName));
        services.TryAddSingleton(TimeProvider.System);

        var platformOptions = new IdentityPlatformOptions();
        configuration.GetSection(IdentityPlatformOptions.SectionName).Bind(platformOptions);
        return platformOptions;
    }

    private static void RegisterPersistence(
        IServiceCollection services,
        IdentityPlatformOptions platformOptions,
        DatabaseRoleKind roleKind)
    {
        services.AddSingleton(sp =>
        {
            var liveConfig = sp.GetRequiredService<IConfiguration>();
            var liveOptions = sp.GetRequiredService<IOptions<IdentityPlatformOptions>>().Value;
            var rawConnection = liveConfig.GetConnectionString("IdentityDb");
            if (string.IsNullOrWhiteSpace(rawConnection)
                && !string.IsNullOrWhiteSpace(liveOptions.DatabaseConnectionSecretName))
            {
                var secretStore = sp.GetRequiredService<ISecretStore>();
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var secretResult = secretStore.GetSecretAsync(
                    liveOptions.DatabaseConnectionSecretName,
                    timeout.Token).GetAwaiter().GetResult();
                rawConnection = secretResult.IsError ? null : secretResult.Value;
            }

            if (string.IsNullOrWhiteSpace(rawConnection))
            {
                throw new InvalidOperationException(
                    "ConnectionStrings:IdentityDb or IdentityPlatform:DatabaseConnectionSecretName is required.");
            }

            var boundedConnection = ConnectionStringPolicy.ApplyRuntimeBounds(
                rawConnection,
                roleKind,
                liveOptions);
            var builder = new NpgsqlDataSourceBuilder(boundedConnection);
            return builder.Build();
        });

        services.AddDbContextPool<IdentityDbContext>(
            (sp, dbOptions) =>
            {
                var dataSource = sp.GetRequiredService<NpgsqlDataSource>();
                var interceptors = sp.GetServices<DbCommandInterceptor>().ToArray();
                dbOptions.UseNpgsql(
                    dataSource,
                    npgsql => npgsql.MigrationsAssembly("Sankrav.Identity.Migrations"));
                dbOptions.UseModel(Persistence.Generated.CompiledModel.IdentityDbContextModel.Instance);
                dbOptions.UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking);
                if (interceptors.Length > 0)
                {
                    dbOptions.AddInterceptors(interceptors);
                }
            },
            Math.Max(1, platformOptions.DbContextPoolSize));

        services.AddScoped<IUnitOfWork, EfUnitOfWork>();
        services.AddScoped<IFeatureSwitchRepository, FeatureSwitchRepository>();
        services.AddScoped<IDatabaseReadinessProbe>(sp =>
            new DatabaseReadinessProbe(sp.GetRequiredService<IdentityDbContext>));
    }

    private static void RegisterSecretsAndDataProtection(
        IServiceCollection services,
        IHostEnvironment environment,
        DatabaseRoleKind roleKind)
    {
        services.AddSingleton<ISecretStore>(sp =>
        {
            var secretOptions = sp.GetRequiredService<IOptions<SecretStoreOptions>>();
            var provider = secretOptions.Value.Provider;

            if (string.Equals(provider, "AzureKeyVault", StringComparison.OrdinalIgnoreCase))
            {
                var vaultUri = secretOptions.Value.KeyVaultUri;
                if (string.IsNullOrWhiteSpace(vaultUri))
                {
                    throw new InvalidOperationException("SecretStore:KeyVaultUri is required for AzureKeyVault.");
                }

                return AzureKeyVaultSecretStore.Create(
                    vaultUri,
                    secretOptions.Value.HealthProbeSecretName,
                    secretOptions.Value.ProductVaultUri);
            }

            if (string.Equals(provider, "LocalFile", StringComparison.OrdinalIgnoreCase))
            {
                if (!(environment.IsDevelopment() || environment.IsEnvironment("Testing") || environment.IsEnvironment("Local")))
                {
                    throw new InvalidOperationException(
                        "SecretStore:Provider 'LocalFile' is forbidden outside Development, Local and Testing.");
                }

                return new LocalFileSecretStore(secretOptions);
            }

            throw new InvalidOperationException(
                $"Unsupported SecretStore:Provider '{provider}'. Allowed values: AzureKeyVault, LocalFile.");
        });

        services.AddSingleton<SecretStoreKeyMaterialProvider>();
        services.AddSingleton<IServiceCredentialProvider, ServiceCredentialProvider>();
        services.AddSingleton<SecretHealthMonitor>();
        services.AddSingleton<Application.Features.Health.ISecretStoreHealth>(sp => sp.GetRequiredService<SecretHealthMonitor>());
        services.AddHostedService(sp => sp.GetRequiredService<SecretHealthMonitor>());
        services.AddSingleton<KeyRingHealthProbe>();
        services.AddSingleton<IKeyRingHealthProbe>(sp => sp.GetRequiredService<KeyRingHealthProbe>());
        services.AddSingleton<KeyMaterialHealthProbe>();
        services.AddSingleton<IKeyMaterialHealthProbe>(sp => sp.GetRequiredService<KeyMaterialHealthProbe>());

        if (roleKind == DatabaseRoleKind.HostRuntime)
        {
            services.AddDataProtection()
                .SetApplicationName("Sankrav.Identity")
                .PersistKeysToDbContext<IdentityDbContext>();

            services.AddSingleton<IConfigureOptions<KeyManagementOptions>>(sp =>
                new ConfigureOptions<KeyManagementOptions>(opts =>
                {
                    opts.XmlEncryptor = new SecretStoreXmlEncryptor(
                        sp.GetRequiredService<ISecretStore>(),
                        sp.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>());
                }));
        }
    }

    private static void RegisterDeliveryAndObservability(
        IServiceCollection services,
        IHostEnvironment environment,
        IdentityPlatformOptions platformOptions)
    {
        services.PostConfigure<DeliveryOptions>(o =>
        {
            o.LocalSmtp = environment.IsEnvironment("Local") || environment.IsDevelopment() || environment.IsEnvironment("Testing");
            o.Issuer = platformOptions.IssuerUri.TrimEnd('/');
        });
        services.AddHttpClient("SmsSimulator", client => client.Timeout = TimeSpan.FromSeconds(5));
        services.AddScoped<DatabaseSinkOutboundMessageDispatcher>();
        services.AddScoped<IOutboundMessageDispatcher>(sp =>
            sp.GetRequiredService<DatabaseSinkOutboundMessageDispatcher>());
        services.AddScoped<ICapturedMessageReader>(sp =>
            sp.GetRequiredService<DatabaseSinkOutboundMessageDispatcher>());
        services.AddScoped<DeliveryOutboxProcessor>();
        services.AddScoped<IDeliveryOutboxProcessor>(sp => sp.GetRequiredService<DeliveryOutboxProcessor>());
        services.AddSingleton(_ => new LogEventRedactor(maskPersonalData: true));
        services.AddSingleton<ISafeErrorFactory, SafeErrorFactory>();
        services.AddIdentityOpenTelemetry(environment, platformOptions);
    }
}
