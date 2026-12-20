using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;
using Sankrav.Identity.Migrations.Seed;

namespace Sankrav.Identity.Migrations;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var command = args.Length > 0 ? args[0].ToLowerInvariant() : "migrate";
        var bootstrapSecrets = args.Contains("--bootstrap-local-secrets", StringComparer.OrdinalIgnoreCase);

        var env = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
            ?? Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT")
            ?? string.Empty;

        // Fail-closed allow-list: seeding and destructive resets are allowed ONLY in local/test environments.
        if (command is "seed" or "drop-recreate" or "seed-volume")
        {
            if (!DatabaseOperations.IsAllowedNonProductionEnvironment(env))
            {
                Console.Error.WriteLine(
                    $"Command '{command}' is allowed only in Development, Local, or Testing (current: '{env}').");
                return 3;
            }
        }

        if (command == "drop-recreate"
            && !string.Equals(
                Environment.GetEnvironmentVariable("IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS"),
                "true",
                StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("Set IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS=true to run drop-recreate.");
            return 3;
        }

        await using var dbContext = IdentityDbContextFactory.CreateDbContext(allowDesignTimeFallback: false);

        var configuredSigningKeyId = Environment.GetEnvironmentVariable("SecretStore__ActiveSigningKeyId")
            ?? Environment.GetEnvironmentVariable("IDENTITY_SIGNING_KEY_ID");
        var hostSecretOptions = BuildHostSecretOptions(configuredSigningKeyId);
        var workerSecretOptions = new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = Environment.GetEnvironmentVariable("IDENTITY_WORKER_SECRETS_PATH")
                ?? ".local-secrets/worker-secrets.json",
        };

        return command switch
        {
            "migrate" => await MigrateAsync(dbContext),
            "apply-grants" => await DatabaseOperations.ApplyGrantsAsync(dbContext),
            "deploy" => await DeployAsync(dbContext, configuredSigningKeyId, env),
            "bootstrap-roles" => await DatabaseOperations.BootstrapRolesAsync(dbContext),
            "list-switches" => await DatabaseOperations.ListSwitchesAsync(dbContext),
            "set-switch" => await RunSetSwitchAsync(dbContext, args),
            "seed-clients" => await RunSeedClientsAsync(dbContext, args),
            "verify-client-draft" => await RegistrationVerifier.VerifyAsync(dbContext, args, new RegistrationNetworkTransport()),
            "activate-client-revision" => await RegistrationActivation.ActivateAsync(dbContext, args),
            "publish-client-draft" => await RegistrationPublisher.PublishAsync(dbContext, args),
            "adopt-client" => await RegistrationOwnershipOperations.AdoptAsync(dbContext, args),
            "list-clients" => await DatabaseOperations.ListClientsAsync(dbContext),
            "set-client-disabled" => await RunSetClientDisabledAsync(dbContext, args),
            "replay-events" => await RunReplayEventsAsync(dbContext, args),
            "list-delivery-controls" => await Stage6CliOperations.ListDeliveryControlsAsync(dbContext),
            "set-delivery-control" => await RunSetDeliveryControlAsync(dbContext, args),
            "list-event-keys" or "register-event-key" or "promote-event-key" or "retire-event-key" or "deny-event-key" =>
                await Stage6CliOperations.RunEventKeyCommandAsync(dbContext, command, args),
            "disable-account" or "enable-account" or "close-account"
                or "withdraw-contact-verification" or "request-deletion-review" =>
                await Stage6CliOperations.RunAccountLifecycleCommandAsync(dbContext, command, args),
            "list-keys" or "register-next-key" or "promote-key" or "retire-key" or "deny-key" =>
                await RunKeyCommandAsync(dbContext, command, args),
            "seed" => await SeedAsync(dbContext, hostSecretOptions, workerSecretOptions, bootstrapSecrets),
            "drop-recreate" => await DropRecreateAsync(dbContext, hostSecretOptions, workerSecretOptions, bootstrapSecrets),
            "seed-volume" => await SeedVolumeAsync(dbContext, ParseCount(args, 10_000)),
            "verify-schema" => await VerifySchemaAsync(dbContext),
            _ => FailUnknownCommand(command),
        };
    }

    private static SecretStoreOptions BuildHostSecretOptions(string? configuredSigningKeyId) => new()
    {
        Provider = "LocalFile",
        LocalStorePath = Environment.GetEnvironmentVariable("IDENTITY_HOST_SECRETS_PATH")
            ?? ".local-secrets/host-secrets.json",
        ActiveSigningKeyId = configuredSigningKeyId ?? "kid-local-2026-01",
        ActiveEncryptionKeyId = Environment.GetEnvironmentVariable("IDENTITY_ENCRYPTION_KEY_ID")
            ?? "enc-local-2026-01",
        ActiveDataProtectionKeyId = Environment.GetEnvironmentVariable("IDENTITY_DP_KEY_ID")
            ?? "dp-local-2026-01",
    };

    private static async Task<int> RunSeedClientsAsync(IdentityDbContext dbContext, string[] args)
    {
        var env = ParseOption(args, "--env") ?? "local";
        var file = ParseOption(args, "--file");
        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        var seeder = new ClientRegistrySeeder(dbContext, TimeProvider.System);
        var result = await seeder.SeedEnvironmentAsync(env, actor, CancellationToken.None, file);
        if (result.IsError)
        {
            Console.Error.WriteLine($"Client registry seed failed: {result.FirstError.Code} - {result.FirstError.Description}");
            return 1;
        }

        Console.WriteLine($"Seeded {result.Value} reviewed client registrations for environment '{env}'.");
        return 0;
    }

    private static async Task<int> RunSetClientDisabledAsync(IdentityDbContext dbContext, string[] args)
    {
        if (args.Length < 3 || !bool.TryParse(args[2], out var disabled))
        {
            Console.Error.WriteLine("Usage: set-client-disabled <clientId> <true|false> --reason <reason>");
            return 2;
        }

        var reason = ParseOption(args, "--reason") ?? string.Empty;
        return await DatabaseOperations.SetClientDisabledAsync(dbContext, args[1], disabled, reason);
    }

    private static async Task<int> RunReplayEventsAsync(IdentityDbContext dbContext, string[] args)
    {
        var product = ParseOption(args, "--product");
        var fromRaw = ParseOption(args, "--from-position");
        var toRaw = ParseOption(args, "--to-position");
        if (string.IsNullOrWhiteSpace(product)
            || !long.TryParse(fromRaw, System.Globalization.CultureInfo.InvariantCulture, out var fromPosition)
            || fromPosition < 1)
        {
            Console.Error.WriteLine(
                "Usage: replay-events --product <product> --from-position <pos> [--to-position <pos>]");
            return 2;
        }

        long? toPosition = null;
        if (!string.IsNullOrWhiteSpace(toRaw))
        {
            if (!long.TryParse(toRaw, System.Globalization.CultureInfo.InvariantCulture, out var parsedTo)
                || parsedTo < fromPosition)
            {
                Console.Error.WriteLine("Invalid --to-position.");
                return 2;
            }

            toPosition = parsedTo;
        }

        return await DatabaseOperations.ReplayEventsAsync(dbContext, product, fromPosition, toPosition);
    }

    private static async Task<int> RunSetDeliveryControlAsync(IdentityDbContext dbContext, string[] args)
    {
        if (args.Length < 4 || !bool.TryParse(args[3], out var enabled))
        {
            Console.Error.WriteLine(
                "Usage: set-delivery-control <product_events|client_logout> <key> <true|false> --reason <reason>");
            return 2;
        }

        var reason = ParseOption(args, "--reason") ?? string.Empty;
        return await DatabaseOperations.SetDeliveryControlAsync(dbContext, args[1], args[2], enabled, reason);
    }

    private static async Task<int> RunSetSwitchAsync(IdentityDbContext dbContext, string[] args)
    {
        if (args.Length < 3 || !bool.TryParse(args[2], out var enabled))
        {
            Console.Error.WriteLine("Usage: set-switch <name> <true|false> --reason <reason>");
            return 2;
        }

        var reason = ParseOption(args, "--reason") ?? string.Empty;
        return await DatabaseOperations.SetSwitchAsync(dbContext, args[1], enabled, reason);
    }

    private static string? ParseOption(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static async Task<int> MigrateAsync(IdentityDbContext dbContext)
    {
        await dbContext.Database.MigrateAsync();
        Console.WriteLine("Migrations applied successfully.");
        return 0;
    }

    private static Task<int> RunKeyCommandAsync(IdentityDbContext dbContext, string command, string[] args)
    {
        var overlapHours = ParseEnvInt("OidcServer__KeyOverlapHours", 24);
        var rotationDays = ParseEnvInt("OidcServer__KeyRotationIntervalDays", 90);
        return command switch
        {
            "list-keys" => KeyRegistryCliOperations.ListKeysAsync(dbContext, rotationDays),
            "register-next-key" => args.Length >= 2
                ? KeyRegistryCliOperations.RegisterNextKeyAsync(dbContext, args[1])
                : Task.FromResult(FailUsage("Usage: register-next-key <keyId>")),
            "promote-key" => args.Length >= 2
                ? KeyRegistryCliOperations.PromoteKeyAsync(
                    dbContext, args[1], args.Contains("--force", StringComparer.OrdinalIgnoreCase), overlapHours)
                : Task.FromResult(FailUsage("Usage: promote-key <keyId> [--force]")),
            "retire-key" => args.Length >= 2
                ? KeyRegistryCliOperations.RetireKeyAsync(
                    dbContext, args[1], args.Contains("--force", StringComparer.OrdinalIgnoreCase), overlapHours)
                : Task.FromResult(FailUsage("Usage: retire-key <keyId> [--force]")),
            "deny-key" => args.Length >= 2
                ? KeyRegistryCliOperations.DenyKeyAsync(
                    dbContext,
                    args[1],
                    ParseOption(args, "--replacement"),
                    args.Contains("--force", StringComparer.OrdinalIgnoreCase))
                : Task.FromResult(FailUsage("Usage: deny-key <keyId> [--replacement <nextKeyId>] [--force]")),
            _ => Task.FromResult(FailUnknownCommand(command)),
        };
    }

    private static int ParseEnvInt(string name, int defaultValue) =>
        int.TryParse(
            Environment.GetEnvironmentVariable(name),
            System.Globalization.CultureInfo.InvariantCulture,
            out var parsed)
            ? Math.Max(0, parsed)
            : defaultValue;

    private static int FailUsage(string usage)
    {
        Console.Error.WriteLine(usage);
        return 2;
    }

    private static async Task<int> DeployAsync(
        IdentityDbContext dbContext,
        string? configuredSigningKeyId,
        string environmentName)
    {
        var signingKeyId = configuredSigningKeyId?.Trim();
        if (string.IsNullOrWhiteSpace(signingKeyId))
        {
            if (!DatabaseOperations.IsAllowedNonProductionEnvironment(environmentName))
            {
                Console.Error.WriteLine(
                    "SecretStore__ActiveSigningKeyId is required for deploy outside Development, Local, or Testing.");
                return 2;
            }

            signingKeyId = "kid-local-2026-01";
        }

        await MigrateAsync(dbContext);
        await DatabaseOperations.ApplyGrantsAsync(dbContext);
        await KeyRegistryCliOperations.EnsureBootstrapKeyIfEmptyAsync(dbContext, signingKeyId);
        return await VerifySchemaAsync(dbContext);
    }

    private static async Task<int> SeedAsync(
        IdentityDbContext dbContext,
        SecretStoreOptions hostSecretOptions,
        SecretStoreOptions workerSecretOptions,
        bool bootstrapSecrets)
    {
        string? eventPublicJwk = null;
        if (bootstrapSecrets)
        {
            var hostStore = new LocalFileSecretStore(Options.Create(hostSecretOptions));
            await PlatformSeeder.BootstrapHostLocalSecretsAsync(hostStore, hostSecretOptions, CancellationToken.None);

            var workerStore = new LocalFileSecretStore(Options.Create(workerSecretOptions));
            await PlatformSeeder.ShareDeliveryKeyAsync(hostStore, workerStore, CancellationToken.None);
            eventPublicJwk = await PlatformSeeder.BootstrapWorkerLocalSecretsAsync(
                workerStore,
                workerSecretOptions.HealthProbeSecretName,
                CancellationToken.None);
        }

        var seeder = new PlatformSeeder(dbContext, TimeProvider.System);
        await seeder.SeedFixturesAsync(hostSecretOptions.ActiveSigningKeyId, CancellationToken.None);
        if (!string.IsNullOrWhiteSpace(eventPublicJwk))
        {
            await seeder.SeedEventKeyReferenceAsync("ekid-local-2026-01", eventPublicJwk, CancellationToken.None);
        }

        Console.WriteLine("Seed fixtures applied successfully.");
        return 0;
    }

    private static async Task<int> DropRecreateAsync(
        IdentityDbContext dbContext,
        SecretStoreOptions hostSecretOptions,
        SecretStoreOptions workerSecretOptions,
        bool bootstrapSecrets)
    {
        await dbContext.Database.ExecuteSqlRawAsync("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;");
        await dbContext.Database.MigrateAsync();
        await DatabaseOperations.ApplyGrantsAsync(dbContext);
        return await SeedAsync(dbContext, hostSecretOptions, workerSecretOptions, bootstrapSecrets);
    }

    private static async Task<int> SeedVolumeAsync(IdentityDbContext dbContext, int count)
    {
        var seeder = new PlatformSeeder(dbContext, TimeProvider.System);
        await seeder.SeedVolumeUsersAsync(count, CancellationToken.None);
        await seeder.SeedVolumeQueuesAsync(count, CancellationToken.None);
        Console.WriteLine($"Volume seed applied for {count} accounts, {3L * count} authorization rows and {10L * count} deliveries.");
        return 0;
    }

    private static async Task<int> VerifySchemaAsync(IdentityDbContext dbContext)
    {
        var pending = await dbContext.Database.GetPendingMigrationsAsync();
        if (pending.Any())
        {
            Console.Error.WriteLine($"Pending migrations remain: {string.Join(", ", pending)}");
            return 1;
        }

        var applied = await dbContext.Database.GetAppliedMigrationsAsync();
        Console.WriteLine($"Schema up to date. Latest migration: {applied.LastOrDefault() ?? "none"}");
        return 0;
    }

    private static int ParseCount(string[] args, int defaultValue)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--accounts", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(args[i + 1], out var parsed)
                && parsed > 0)
            {
                return parsed;
            }
        }

        return defaultValue;
    }

    private static int FailUnknownCommand(string command)
    {
        Console.Error.WriteLine(
            $"Unknown command '{command}'. Supported: " +
            "migrate, apply-grants, deploy, bootstrap-roles, list-switches, set-switch, " +
            "seed-clients, list-clients, set-client-disabled, seed, drop-recreate, seed-volume, verify-schema.");
        return 2;
    }
}
