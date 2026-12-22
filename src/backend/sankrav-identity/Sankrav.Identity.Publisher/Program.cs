using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Infrastructure.Middleware;
using Sankrav.Identity.Publisher;

var builder = WebApplication.CreateBuilder(args);
var settings = builder.Configuration;
// Behind a proxy that handles HTTPS, such as Azure's, the proxy asks for the certificate and passes it on.
var proxies = settings.GetSection("IdentityPlatform:TrustedProxyCidrs").Get<string[]>() ?? [];
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(server => Listeners.Configure(server, proxies.Length > 0));
builder.Services.AddSingleton(_ => PublisherDatabase.Open(settings));
builder.Services.AddSingleton(_ => ProductStores.From(settings));
builder.Services.AddSingleton<CredentialBroker>();
builder.Services.AddSingleton<IRegistrationNetworkTransport, RegistrationNetworkTransport>();
builder.Services.AddSingleton<PublicationChecks>();
builder.Services.AddSingleton<ReleaseQueue>();
builder.Services.AddSingleton<BindingChanges>();
builder.Services.AddHostedService<PublishingService>();
builder.Services.AddHostedService<ServerReviewWorker>();
var app = builder.Build();
// The certificate check needs the proxy's own address, which the next step replaces with the visitor's.
ForwardedCertificates.Use(app, proxies);
app.UseForwardedHeaders(TrustedProxies.CreateOptions(proxies));
PrivateApi.MapEndpoints(app);
app.Lifetime.ApplicationStopping.Register(app.Services.GetRequiredService<BindingChanges>().Close);
await app.RunAsync();
