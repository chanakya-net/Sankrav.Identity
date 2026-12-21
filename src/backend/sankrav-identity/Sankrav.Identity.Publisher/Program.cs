using Sankrav.Identity.Application.Publishing;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Npgsql;
using Sankrav.Identity.Publisher;

var builder = WebApplication.CreateBuilder(args);
var settings = builder.Configuration;
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(server =>
{
    server.Limits.MaxRequestBodySize = 32768;
    server.ListenAnyIP(8080);
    server.ListenAnyIP(8443, endpoint => endpoint.UseHttps(tls =>
    {
        tls.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        // TLS proves key possession. Every route separately pins the exact leaf to an independent authority record.
        tls.ClientCertificateValidation = (cert, _, _) =>
            cert.NotBefore.ToUniversalTime() <= DateTime.UtcNow && cert.NotAfter.ToUniversalTime() > DateTime.UtcNow;
    }));
});
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(settings.GetConnectionString("Publisher")!));
builder.Services.AddSingleton(_ => ProductStores.From(settings));
builder.Services.AddSingleton<CredentialBroker>();
builder.Services.AddSingleton<IRegistrationNetworkTransport, RegistrationNetworkTransport>();
builder.Services.AddSingleton<PublicationChecks>();
builder.Services.AddSingleton<ReleaseQueue>();
builder.Services.AddHostedService<PublishingService>();
builder.Services.AddHostedService<ServerReviewWorker>();
var app = builder.Build();
PrivateApi.MapEndpoints(app);
await app.RunAsync();
