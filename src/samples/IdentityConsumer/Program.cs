using System.Security.Cryptography.X509Certificates;
using Sankrav.Identity.Client;
using Microsoft.AspNetCore.Antiforgery;
using Sankrav.Identity.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
if (!builder.Environment.IsDevelopment())
{
    throw new InvalidOperationException("This single-process sample is restricted to Development.");
}
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
var trust = builder.Configuration.GetSection("Binding").Get<IdentityBindingTrust>();
using var certificate = trust is null ? null : X509Certificate2.CreateFromPemFile(
    builder.Configuration["ClientCertificate"]!, builder.Configuration["ClientPrivateKey"]!);
if (trust != null)
{
    builder.Services.AddRuntimeSankravIdentity(trust with { AllowEventConfirmation = true }, certificate!, new(["/"], "/", "/"));
    builder.Services.AddHostedService<ConfirmationSender>();
}
else
{
    builder.Services.AddSankravIdentity(builder.Configuration.GetSection("OperatorIdentity"), new(["/"], "/", "/"));
    builder.Services.AddSingleton<IIdentityCredentialSource, Secrets>();
}
builder.Services.AddSingleton<IIdentityAttemptStore, Attempts>();
builder.Services.AddScoped<IIdentityCompletion, LocalPolicy>();
builder.Services.AddSingleton<IIdentityInbox, Inbox>();
var app = builder.Build();
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers.ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'";
    if (!context.Request.IsHttps)
    {
        context.Response.StatusCode = 400;
        return;
    }
    await next(context);
});
app.UseDefaultFiles();
app.UseStaticFiles();
app.MapGet("/csrf", (HttpContext context, IAntiforgery csrf) => Results.Text(csrf.GetAndStoreTokens(context).RequestToken!));
if (trust != null)
{
    app.MapRuntimeSankravIdentity();
    app.MapGet(trust.LogoutReturnPath, () => Results.LocalRedirect("/"));
    app.MapMethods(trust.LogoutReturnPath, ["HEAD"], () => Results.NoContent());
}
else
{
    app.MapSankravIdentityWeb();
    app.MapSankravIdentityReceivers();
}
await app.RunAsync();
