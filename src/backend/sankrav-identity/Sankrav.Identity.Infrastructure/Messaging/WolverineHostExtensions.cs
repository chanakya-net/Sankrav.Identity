using System.Reflection;
using JasperFx;
using JasperFx.CodeGeneration;
using JasperFx.CodeGeneration.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Wolverine;
using Wolverine.Configuration;
using Wolverine.FluentValidation;

namespace Sankrav.Identity.Infrastructure.Messaging;

public static class WolverineHostExtensions
{
    public static IServiceCollection AddSankravIdentityWolverine(
        this IServiceCollection services,
        Assembly applicationAssembly,
        IHostEnvironment environment,
        Action<WolverineOptions> configureHost)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(applicationAssembly);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(configureHost);

        var useStaticPreGenerated = !environment.IsDevelopment() && !environment.IsEnvironment("Testing");

        services.CritterStackDefaults(options =>
        {
            options.ApplicationAssembly = applicationAssembly;
            if (useStaticPreGenerated)
            {
                options.Production.GeneratedCodeMode = TypeLoadMode.Static;
                options.Production.AssertAllPreGeneratedTypesExist = true;
            }
            else
            {
                options.Production.GeneratedCodeMode = TypeLoadMode.Dynamic;
            }
        });

        services.AddWolverine(ExtensionDiscovery.ManualOnly, opts =>
        {
            opts.ServiceLocationPolicy = ServiceLocationPolicy.AllowedButWarn;
            if (!useStaticPreGenerated)
            {
                opts.UseRuntimeCompilation();
            }

            opts.UseFluentValidation(RegistrationBehavior.ExplicitRegistration);
            opts.Policies.MessageFailureLogLevel(LogLevel.None);
            opts.Tracking.RecordExceptionsOnSpans = false;
            configureHost(opts);
            opts.ApplicationAssembly = applicationAssembly;
        });

        return services;
    }
}
