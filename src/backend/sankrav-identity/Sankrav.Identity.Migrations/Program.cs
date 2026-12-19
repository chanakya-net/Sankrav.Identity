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

        // Fail-closed allow-list: seeding and destructive resets are allowed ONLY in local/test environments.
        if (command is "seed" or "drop-recreate" or "seed-volume")
        {
            var env = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
                ?? Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT")
                ?? string.Empty;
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

        var hostSecretOptions = new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = Environment.GetEnvironmentVariable("IDENTITY_HOST_SECRETS_PATH")
                ?? ".local-secrets/host-secrets.json",
            ActiveSigningKeyId = Environment.GetEnvironmentVariable("IDENTITY_SIGNING_KEY_ID")
                ?? "kid-local-2026-01",
            ActiveEncryptionKeyId = Environment.GetEnvironmentVariable("IDENTITY_ENCRYPTION_KEY_ID")
                ?? "enc-local-2026-01",
            ActiveDataProtectionKeyId = Environment.GetEnvironmentVariable("IDENTITY_DP_KEY_ID")
                ?? "dp-local-2026-01",
        };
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
            "deploy" => await DeployAsync(dbContext),
            "bootstrap-roles" => await DatabaseOperations.BootstrapRolesAsync(dbContext),
            "list-switches" => await DatabaseOperations.ListSwitchesAsync(dbContext),
            "set-switch" => await RunSetSwitchAsync(dbContext, args),
            "seed" => await SeedAsync(dbContext, hostSecretOptions, workerSecretOptions, bootstrapSecrets),
            "drop-recreate" => await DropRecreateAsync(dbContext, hostSecretOptions, workerSecretOptions, bootstrapSecrets),
            "seed-volume" => await SeedVolumeAsync(dbContext, ParseCount(args, 10_000)),
            "verify-schema" => await VerifySchemaAsync(dbContext),
            _ => FailUnknownCommand(command),
        };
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

    private static async Task<int> DeployAsync(IdentityDbContext dbContext)
    {
        await MigrateAsync(dbContext);
        await DatabaseOperations.ApplyGrantsAsync(dbContext);
        return await VerifySchemaAsync(dbContext);
    }

    private static async Task<int> SeedAsync(
        IdentityDbContext dbContext,
        SecretStoreOptions hostSecretOptions,
        SecretStoreOptions workerSecretOptions,
        bool bootstrapSecrets)
    {
        if (bootstrapSecrets)
        {
            var hostStore = new LocalFileSecretStore(Options.Create(hostSecretOptions));
            await PlatformSeeder.BootstrapHostLocalSecretsAsync(hostStore, hostSecretOptions, CancellationToken.None);

            var workerStore = new LocalFileSecretStore(Options.Create(workerSecretOptions));
            await PlatformSeeder.ShareDeliveryKeyAsync(hostStore, workerStore, CancellationToken.None);
            await PlatformSeeder.BootstrapWorkerLocalSecretsAsync(
                workerStore,
                workerSecretOptions.HealthProbeSecretName,
                CancellationToken.None);
        }

        var seeder = new PlatformSeeder(dbContext, TimeProvider.System);
        await seeder.SeedFixturesAsync(hostSecretOptions.ActiveSigningKeyId, CancellationToken.None);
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
            "migrate, apply-grants, deploy, bootstrap-roles, list-switches, set-switch, seed, drop-recreate, seed-volume, verify-schema.");
        return 2;
    }
}
