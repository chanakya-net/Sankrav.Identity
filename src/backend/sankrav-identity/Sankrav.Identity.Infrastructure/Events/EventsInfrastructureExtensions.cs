using ErrorOr;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Oidc;

namespace Sankrav.Identity.Infrastructure.Events;

public static class EventsInfrastructureExtensions
{
    public static IAccountLifecycleService CreateCliLifecycleService(
        NpgsqlDataSource database,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(database);
        ArgumentNullException.ThrowIfNull(clock);
        var accountOptions = Options.Create(new AccountOptions());
        var eventsOptions = Options.Create(new SessionsEventsOptions());
        var secrets = new AccountSecrets(new CliNoopSecretStore());
        var limits = new AccountLimits(database, secrets, accountOptions);
        var writer = new CredentialWriter(database, limits, secrets, accountOptions, eventsOptions);
        return new AccountLifecycleStore(database, writer, clock);
    }

    public static IEventSigningKeyManager CreateCliEventSigningKeyManager(
        NpgsqlDataSource database,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(database);
        ArgumentNullException.ThrowIfNull(clock);
        return new EventSigningKeyStore(database, Options.Create(new OidcServerOptions()), clock);
    }

    private sealed class CliNoopSecretStore : ISecretStore
    {
        public Task<ErrorOr<string>> GetSecretAsync(string secretName, CancellationToken cancellationToken) =>
            Task.FromResult<ErrorOr<string>>(Errors.Account.Unavailable);

        public Task<ErrorOr<Success>> SetSecretAsync(string secretName, string value, CancellationToken cancellationToken) =>
            Task.FromResult<ErrorOr<Success>>(Errors.Account.Unavailable);

        public Task<bool> SecretExistsAsync(string secretName, CancellationToken cancellationToken) =>
            Task.FromResult(false);

        public Task<bool> IsHealthyAsync(CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }

    public static IServiceCollection AddEventsInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration,
        DatabaseRoleKind roleKind)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.AddOptions<SessionsEventsOptions>()
            .Bind(configuration.GetSection(SessionsEventsOptions.SectionName));

        if (roleKind is DatabaseRoleKind.HostRuntime or DatabaseRoleKind.WorkerRuntime)
        {
            services.AddSingleton<RegistryPulse>();
            services.AddHostedService<RegistryObserver>();
        }

        if (roleKind == DatabaseRoleKind.HostRuntime)
        {
            services.AddScoped<ServiceAdmission>();
            services.AddScoped<IStatusQueryService, StatusQueryStore>();
            services.AddScoped<ISignalService, SignalStore>();
            services.AddScoped<Sankrav.Identity.Infrastructure.Cases.CustomerCases>();
            services.AddScoped<ISnapshotService, SnapshotStore>();
            services.AddScoped<IBackendSessionService, BackendSessionStore>();
            services.AddScoped<ISessionExpirySweeper, SessionExpirySweeper>();
            services.AddScoped<Application.Publishing.IApplicationTests, Publishing.ApplicationTestStore>();
            services.AddScoped<IAccountLifecycleService, AccountLifecycleStore>();
            services.AddScoped<IEventOutboxAdminService, EventOutboxAdminStore>();
            services.AddSingleton<IEventSigningKeyManager, EventSigningKeyStore>();
        }
        else if (roleKind == DatabaseRoleKind.WorkerRuntime)
        {
            services.AddHttpClient(EventHttpDispatcher.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(10))
                .RemoveAllLoggers()
                .ConfigurePrimaryHttpMessageHandler(sp => new ReceiverTransport(
                    sp.GetRequiredService<NpgsqlDataSource>(),
                    sp.GetRequiredService<IOptions<SessionsEventsOptions>>().Value.AllowPublicReceivers).Create());
            services.AddSingleton<WorkerEventSigningKeyCache>();
            services.AddSingleton<ProductEndpointCache>();
            services.AddSingleton<EventHttpDispatcher>();
            services.AddSingleton<LifecycleEventDeliveryProcessor>();
        }

        return services;
    }
}
