using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Client;

namespace Sankrav.Identity.AspNetCore;

public static class IdentityAdapter
{
    public static IServiceCollection AddSankravIdentity(
        this IServiceCollection services, IConfiguration section, IdentityWebRoutes routes)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(section);
        ArgumentNullException.ThrowIfNull(routes);
        services.AddSankravIdentityClient(section);
        return AddBrowser(services, routes);
    }

    internal static IServiceCollection AddBrowser(IServiceCollection services, IdentityWebRoutes routes)
    {
        if (routes.ReturnPages is not { Length: > 0 and <= 64 } || !routes.ReturnPages.All(Local)
            || !Local(routes.CompletionPage) || !Local(routes.ErrorPage))
        {
            throw new ArgumentException("Explicit local return pages are required.", nameof(routes));
        }
        services.AddDataProtection();
        services.AddAntiforgery(o => o.HeaderName = "X-CSRF");
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(routes);
        services.AddScoped<IdentityBrowser>();
        services.AddScoped<IdentityReceivers>();
        return services;
    }

    public static void MapSankravIdentityWeb(this IEndpointRouteBuilder app, string prefix = "/auth/identity")
    {
        ArgumentNullException.ThrowIfNull(app);
        var settings = app.ServiceProvider.GetRequiredService<IOptions<IdentityClientOptions>>().Value;
        if (!Local(prefix) || settings.CallbackPath != prefix + "/callback")
        {
            throw new InvalidOperationException("Callback route differs from the registered URI.");
        }
        var web = app.MapGroup(prefix).AddEndpointFilter((context, next) => GuardAsync(context, next, false));
        web.MapPost("/start", (HttpContext http, IdentityBrowser flow) => flow.StartAsync(http));
        if (settings.CredentialReferences.Invitations != null)
        {
            web.MapPost("/invitation", (HttpContext http, IdentityBrowser flow) => flow.StartInvitationAsync(http));
        }
        web.MapGet("/callback", (HttpContext http, IdentityBrowser flow) => flow.CallbackAsync(http));
        web.MapPost("/complete", (HttpContext http, IdentityBrowser flow) => flow.CompleteAsync(http));
    }

    public static void MapSankravIdentityReceivers(this IEndpointRouteBuilder app, string prefix = "/internal/identity")
    {
        ArgumentNullException.ThrowIfNull(app);
        if (!Local(prefix))
        {
            throw new ArgumentException("A local receiver path is required.", nameof(prefix));
        }
        var api = app.MapGroup(prefix).AddEndpointFilter((context, next) => GuardAsync(context, next, true));
        api.MapPost("/events", (HttpContext http, IdentityReceivers receiver) => receiver.EventsAsync(http));
        api.MapPost("/backchannel-logout", (HttpContext http, IdentityReceivers receiver) => receiver.LogoutAsync(http));
    }

    public static Task CancelSankravIdentityAsync(this HttpContext http)
    {
        ArgumentNullException.ThrowIfNull(http);
        return http.RequestServices.GetRequiredService<IdentityBrowser>().CancelAsync(http);
    }

    private static bool Local(string path) =>
        path is { Length: > 0 and <= 256 } && path[0] == '/' && !path.Contains("//", StringComparison.Ordinal)
        && path.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_');

    internal static async ValueTask<object?> GuardAsync(
        EndpointFilterInvocationContext invocation, EndpointFilterDelegate next, bool receiver)
    {
        var http = invocation.HttpContext;
        IdentityClientOptions settings;
        try
        {
            settings = http.RequestServices.GetRequiredService<IOptions<IdentityClientOptions>>().Value;
        }
        catch (IdentityClientException)
        {
            return Unavailable(http);
        }
        var origin = receiver ? settings.ReceiverOrigin ?? settings.PublicOrigin : settings.PublicOrigin;
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (!http.Request.IsHttps || !http.Request.Host.HasValue || http.Request.PathBase.HasValue
            || !Uri.TryCreate("https://" + http.Request.Host.Value, UriKind.Absolute, out var requested)
            || requested.UserInfo.Length != 0 || !string.Equals(requested.GetLeftPart(UriPartial.Authority), origin,
                StringComparison.OrdinalIgnoreCase))
        {
            return Results.BadRequest();
        }
        try
        {
            if (!receiver && HttpMethods.IsPost(http.Request.Method)
                && !await http.RequestServices.GetRequiredService<IAntiforgery>().IsRequestValidAsync(http))
            {
                return Results.Json(new { error = "InvalidCSRF" }, statusCode: 403);
            }
            return await next(invocation);
        }
        catch (IdentityClientException ex)
        {
            return receiver && ex.Code == "invalid_token" ? Results.BadRequest() : Unavailable(http);
        }
        catch (Exception ex) when (ex is BadHttpRequestException or EndOfStreamException)
        {
            return Results.Json(new { error = "InvalidRequest" }, statusCode: 400);
        }
        catch (Exception ex) when (ex is TimeoutException or HttpRequestException or OperationCanceledException or IOException)
        {
            return Unavailable(http);
        }
    }

    private static IResult Unavailable(HttpContext http)
    {
        http.Response.Headers.RetryAfter = "1";
        return Results.Json(new { error = "IdentityUnavailable", accessUnavailable = true }, statusCode: 503);
    }
}
