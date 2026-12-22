using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Sankrav.Identity.Client;

namespace Sankrav.Identity.AspNetCore;

public static class RuntimeAdapter
{
    public static IServiceCollection AddRuntimeSankravIdentity(
        this IServiceCollection services, IdentityBindingTrust trust, X509Certificate2 certificate, IdentityWebRoutes routes,
        Func<HttpContext, string?>? selectClient = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(routes);
        trust.Validate();
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("The workload certificate must have a private key.", nameof(certificate));
        }
        services.AddHttpContextAccessor();
        services.AddSingleton(trust);
        services.AddSingleton<IdentityRuntime>();
        services.AddHostedService<RuntimeBindingPoller>();
        services.AddHttpClient("SankravBinding", client =>
        {
            // One request waits for new settings. IdentityRuntime limits every call itself.
            client.Timeout = Timeout.InfiniteTimeSpan;
            client.MaxResponseContentBufferSize = 1024 * 1024;
        }).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            ClientCertificates = { certificate },
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false
        });
        services.AddHttpClient(IdentityHttp.Name).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            UseCookies = false,
            AllowAutoRedirect = false
        });
        services.AddScoped(sp => Select(sp, trust, selectClient));
        services.AddScoped(sp => sp.GetRequiredService<IdentityRuntimeConnection>().Settings);
        services.AddScoped(sp => sp.GetRequiredService<IdentityRuntimeConnection>().Source);
        services.AddScoped(sp => sp.GetRequiredService<IdentityRuntimeConnection>().Protocol);
        services.AddScoped(sp => sp.GetRequiredService<IdentityRuntimeConnection>().Invitations);
        services.AddScoped(sp => sp.GetRequiredService<IdentityRuntimeConnection>().Messages);
        services.AddScoped(sp => sp.GetRequiredService<IdentityRuntimeConnection>().ProductClient);
        return IdentityAdapter.AddBrowser(services, routes);
    }

    private static IdentityRuntimeConnection Select(
        IServiceProvider services, IdentityBindingTrust trust, Func<HttpContext, string?>? selectClient)
    {
        var http = services.GetRequiredService<IHttpContextAccessor>().HttpContext ?? throw new IdentityClientException("unavailable");
        var origin = "https://" + http.Request.Host.Value;
        var active = services.GetRequiredService<IdentityRuntime>().Active;
        if (origin.Equals(trust.ReceiverOrigin, StringComparison.OrdinalIgnoreCase))
        {
            if (http.Request.Path == trust.EventPath && active.Count > 0)
            {
                // The event audience is the product, common to all sibling clients on this workload.
                return active[0];
            }
            if (http.Request.Path == trust.BackchannelPath && http.Request.Headers["X-Sankrav-Client"] is [string hint])
            {
                return active.FirstOrDefault(c => c.ClientId == hint) ?? throw new IdentityClientException("invalid_client");
            }
            throw new IdentityClientException("invalid_client");
        }

        var requested = selectClient?.Invoke(http);
        var eligible = active.Where(c => c.PublicOrigin.Equals(origin, StringComparison.OrdinalIgnoreCase)
            && (requested == null || requested == c.ClientId)).Take(2).ToArray();
        return eligible is [var match] ? match : throw new IdentityClientException("unavailable");
    }

    public static void MapRuntimeSankravIdentity(this IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var trust = app.ServiceProvider.GetRequiredService<IdentityBindingTrust>();
        var registered = app.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (!registered.IsService(typeof(IIdentityCompletion)) || !registered.IsService(typeof(IIdentityInbox))
            || !registered.IsService(typeof(IIdentityAttemptStore))
            || trust.AllowInvitations && !registered.IsService(typeof(IIdentityInvitationCompletion)))
        {
            throw new InvalidOperationException("Required product integration is missing.");
        }

        // Transport probes establish reachability only. They cannot start an Identity operation.
        app.MapMethods(trust.CallbackPath, ["HEAD"], () => Results.NoContent()).RequireHost(Hosts(trust.PublicOrigins));
        app.MapMethods(trust.EventPath, ["HEAD"], () => Results.NoContent()).RequireHost(new Uri(trust.ReceiverOrigin).Authority);
        app.MapMethods(trust.BackchannelPath, ["HEAD"], () => Results.NoContent()).RequireHost(new Uri(trust.ReceiverOrigin).Authority);
        // Resolve browser and receiver services only inside the guard. An unbound workload has no options yet.
        var web = app.MapGroup("").AddEndpointFilter((ctx, next) => IdentityAdapter.GuardAsync(ctx, next, false));
        web.MapPost("/auth/identity/start", (HttpContext http, IdentityRuntime _) => Browser(http).StartAsync(http));
        web.MapPost("/auth/identity/complete", (HttpContext http, IdentityRuntime _) => Browser(http).CompleteAsync(http));
        web.MapGet(trust.CallbackPath, (HttpContext http, IdentityRuntime _) => Browser(http).CallbackAsync(http));
        if (trust.AllowInvitations)
        {
            web.MapPost("/auth/identity/invitation", (HttpContext http, IdentityRuntime _) => Browser(http).StartInvitationAsync(http));
        }
        var api = app.MapGroup("").AddEndpointFilter((ctx, next) => IdentityAdapter.GuardAsync(ctx, next, true));
        api.MapPost(trust.EventPath, (HttpContext http, IdentityRuntime _) => Receiver(http).EventsAsync(http));
        api.MapPost(trust.BackchannelPath, (HttpContext http, IdentityRuntime _) => Receiver(http).LogoutAsync(http));
    }

    private static string[] Hosts(string[] origins) => origins.Select(o => new Uri(o).Authority).ToArray();

    private static IdentityBrowser Browser(HttpContext http) => http.RequestServices.GetRequiredService<IdentityBrowser>();
    private static IdentityReceivers Receiver(HttpContext http) => http.RequestServices.GetRequiredService<IdentityReceivers>();
}

internal sealed partial class RuntimeBindingPoller(IdentityRuntime runtime, ILogger<RuntimeBindingPoller> log) : BackgroundService
{
    [LoggerMessage(Level = LogLevel.Warning, Message = "Workload binding unavailable ({Failure}). Retrying.")]
    private static partial void Delayed(ILogger logger, string failure);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                try
                {
                    await runtime.RefreshAsync(stoppingToken);
                }
                catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                {
                    Delayed(log, ex.GetType().Name);
                }
                await Task.Delay(runtime.NextDelay, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
        }
    }
}
