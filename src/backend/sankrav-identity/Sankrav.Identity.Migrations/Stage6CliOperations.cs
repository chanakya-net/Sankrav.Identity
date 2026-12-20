using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations;

internal static class Stage6CliOperations
{
    public static async Task<int> RunEventKeyCommandAsync(
        IdentityDbContext dbContext,
        string command,
        string[] args)
    {
        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        await using var ds = NpgsqlDataSource.Create(dbContext.Database.GetConnectionString()!);
        var manager = EventsInfrastructureExtensions.CreateCliEventSigningKeyManager(ds, TimeProvider.System);

        if (command == "list-event-keys")
        {
            var keys = await manager.ListKeysAsync(CancellationToken.None);
            foreach (var key in keys)
            {
                Console.WriteLine($"{key.KeyId}\t{key.State}\t{key.Algorithm}\tcreated={key.CreatedAtUtc:O}");
            }

            return 0;
        }

        if (args.Length < 2 || string.IsNullOrWhiteSpace(args[1]))
        {
            Console.Error.WriteLine($"Usage: {command} <keyId> [options]");
            return 2;
        }

        var keyId = args[1];
        var force = args.Contains("--force", StringComparer.OrdinalIgnoreCase);
        return command switch
        {
            "register-event-key" => await RegisterEventKeyAsync(manager, keyId, ParseOption(args, "--public-jwk"), actor),
            "promote-event-key" => await PrintKeyResultAsync(
                await manager.PromoteNextKeyAsync(keyId, actor, force, CancellationToken.None), "Promoted"),
            "retire-event-key" => await PrintKeyResultAsync(
                await manager.RetirePreviousKeyAsync(keyId, actor, force, CancellationToken.None), "Retired"),
            "deny-event-key" => await PrintKeyResultAsync(
                await manager.DenyKeyAsync(keyId, ParseOption(args, "--replacement"), actor, CancellationToken.None), "Denied"),
            _ => 2,
        };
    }

    public static async Task<int> ListDeliveryControlsAsync(IdentityDbContext dbContext)
    {
        await using var ds = NpgsqlDataSource.Create(dbContext.Database.GetConnectionString()!);
        var store = new EventOutboxAdminStore(ds, TimeProvider.System);
        var result = await store.ListDeliveryControlsAsync(CancellationToken.None);
        if (result.IsError)
        {
            Console.Error.WriteLine($"Failed: {result.FirstError.Code} - {result.FirstError.Description}");
            return 1;
        }

        foreach (var ctrl in result.Value)
        {
            Console.WriteLine($"{ctrl.ScopeKind}\t{ctrl.ScopeKey}\tenabled={ctrl.Enabled}\tby={ctrl.UpdatedBy}");
        }

        return 0;
    }

    public static async Task<int> RunAccountLifecycleCommandAsync(
        IdentityDbContext dbContext,
        string command,
        string[] args)
    {
        if (args.Length < 2 || !Guid.TryParse(args[1], out var accountId))
        {
            Console.Error.WriteLine($"Usage: {command} <accountId> [--reason <reason> | --case-id <caseId>]");
            return 2;
        }

        var actor = await DatabaseOperations.ResolveAuthenticatedCliActorAsync(dbContext);
        await using var ds = NpgsqlDataSource.Create(dbContext.Database.GetConnectionString()!);
        var svc = EventsInfrastructureExtensions.CreateCliLifecycleService(ds, TimeProvider.System);

        if (command == "withdraw-contact-verification")
        {
            if (args.Length < 3 || !Guid.TryParse(args[2], out var contactId))
            {
                Console.Error.WriteLine("Usage: withdraw-contact-verification <accountId> <contactId> --reason <reason>");
                return 2;
            }

            var reason = ParseOption(args, "--reason") ?? string.Empty;
            var res = await svc.WithdrawContactVerificationAsync(accountId, contactId, reason, actor, CancellationToken.None);
            if (res.IsError)
            {
                Console.Error.WriteLine($"Failed: {res.FirstError.Code} - {res.FirstError.Description}");
                return 1;
            }

            Console.WriteLine($"Contact verification withdrawn for {accountId:D}; contactVersion={res.Value}.");
            return 0;
        }

        if (command == "request-deletion-review")
        {
            var caseId = ParseOption(args, "--case-id") ?? string.Empty;
            var res = await svc.RequestDeletionReviewAsync(accountId, caseId, actor, CancellationToken.None);
            if (res.IsError)
            {
                Console.Error.WriteLine($"Failed: {res.FirstError.Code} - {res.FirstError.Description}");
                return 1;
            }

            Console.WriteLine($"Deletion review '{caseId}' recorded for {accountId:D}.");
            return 0;
        }

        var transitionReason = ParseOption(args, "--reason") ?? string.Empty;
        var outcome = command switch
        {
            "disable-account" => await svc.DisableAccountAsync(accountId, transitionReason, actor, CancellationToken.None),
            "enable-account" => await svc.EnableAccountAsync(accountId, transitionReason, actor, CancellationToken.None),
            "close-account" => await svc.CloseAccountAsync(accountId, transitionReason, actor, CancellationToken.None),
            _ => ErrorOr.Error.Validation("cli.unknown", "Unknown command."),
        };
        if (outcome.IsError)
        {
            Console.Error.WriteLine($"Failed: {outcome.FirstError.Code} - {outcome.FirstError.Description}");
            return 1;
        }

        var v = outcome.Value;
        Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"Account {v.AccountId:D} -> {v.Status} (rev={v.SecurityRevision}, revoked={v.RevokedSessions})."));
        return 0;
    }

    private static async Task<int> RegisterEventKeyAsync(
        IEventSigningKeyManager manager,
        string keyId,
        string? jwk,
        string actor)
    {
        if (string.IsNullOrWhiteSpace(jwk))
        {
            Console.Error.WriteLine("Usage: register-event-key <keyId> --public-jwk <json>");
            return 2;
        }

        var result = await manager.RegisterNextKeyAsync(keyId, jwk, actor, CancellationToken.None);
        return await PrintKeyResultAsync(result, "Registered");
    }

    private static Task<int> PrintKeyResultAsync(ErrorOr.ErrorOr<EventKeyRecord> result, string verb)
    {
        if (result.IsError)
        {
            Console.Error.WriteLine($"Event key operation failed: {result.FirstError.Code} - {result.FirstError.Description}");
            return Task.FromResult(1);
        }

        Console.WriteLine($"{verb} event signing key '{result.Value.KeyId}' (state={result.Value.State}).");
        return Task.FromResult(0);
    }

    private static string? ParseOption(string[] args, string flag)
    {
        for (var i = 1; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }
}
