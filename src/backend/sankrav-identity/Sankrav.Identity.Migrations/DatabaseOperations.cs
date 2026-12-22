using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Migrations;

public static class DatabaseOperations
{
    public static bool IsAllowedNonProductionEnvironment(string? environmentName) =>
        string.Equals(environmentName, "Development", StringComparison.OrdinalIgnoreCase)
        || string.Equals(environmentName, "Local", StringComparison.OrdinalIgnoreCase)
        || string.Equals(environmentName, "Testing", StringComparison.OrdinalIgnoreCase);

    public static async Task<int> ApplyGrantsAsync(IdentityDbContext dbContext, string? scriptPath = null)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        var resolvedPath = ResolveGrantsScriptPath(scriptPath);
        var sql = await File.ReadAllTextAsync(resolvedPath);
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        // The same script owns the transaction for psql and the deployment command.
        if (!sql.Contains("BEGIN;", StringComparison.Ordinal) || !sql.TrimEnd().EndsWith("COMMIT;", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Runtime grants require a transactional script.");
        }

        await using var cmd = new NpgsqlCommand(sql, conn);
        await cmd.ExecuteNonQueryAsync();
        Console.WriteLine($"Least-privilege grants applied from {resolvedPath}.");
        return 0;
    }

    /// <summary>Creates or updates the tables and grants of Admin. Its two database roles must exist first.</summary>
    public static async Task ApplyAdminSchemaAsync(IdentityDbContext dbContext)
    {
        await RunScriptsAsync(dbContext, "admin.sql", "admin-workspaces.sql", "server-changes.sql");
        Console.WriteLine("Admin tables and grants applied.");
    }

    /// <summary>Gives Publisher its database access. Its role and Admin's tables must exist first.</summary>
    public static async Task ApplyPublisherGrantsAsync(IdentityDbContext dbContext)
    {
        await RunScriptsAsync(dbContext, "publisher-grants.sql");
        Console.WriteLine("Publisher grants applied.");
    }

    private static async Task RunScriptsAsync(IdentityDbContext dbContext, params string[] scripts)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var connection = await dataSource.OpenConnectionAsync();
        foreach (var script in scripts)
        {
            await using var content = typeof(DatabaseOperations).Assembly.GetManifestResourceStream(script)
                ?? throw new InvalidOperationException($"Script {script} is missing.");
            using var reader = new StreamReader(content);
            await using var command = new NpgsqlCommand(await reader.ReadToEndAsync(), connection);
            await command.ExecuteNonQueryAsync();
        }
    }

    private const string BootstrapRolesSql = """
        SELECT set_config('sankrav.deployer_pw', @deployer, true);
        SELECT set_config('sankrav.host_pw', @host, true);
        SELECT set_config('sankrav.worker_pw', @worker, true);
        SELECT set_config('sankrav.ops_pw', @ops, true);
        DO $$
        DECLARE
          r RECORD;
          caller_role text := current_user;
          target_db text := current_database();
          is_super boolean := false;
          had_set_option boolean := false;
          public_owner text;
        BEGIN
          SELECT rolsuper INTO is_super FROM pg_roles WHERE rolname = caller_role;

          FOR r IN
            SELECT * FROM (VALUES
              ('identity_deployer', current_setting('sankrav.deployer_pw')),
              ('identity_host_runtime', current_setting('sankrav.host_pw')),
              ('identity_worker_runtime', current_setting('sankrav.worker_pw')),
              ('identity_readonly_ops', current_setting('sankrav.ops_pw'))
            ) AS t(role_name, role_pw)
          LOOP
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.role_name) THEN
              EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', r.role_name, r.role_pw);
            ELSE
              EXECUTE format('ALTER ROLE %I WITH PASSWORD %L', r.role_name, r.role_pw);
            END IF;
          END LOOP;

          EXECUTE format('GRANT CONNECT, CREATE ON DATABASE %I TO identity_deployer', target_db);
          EXECUTE format(
            'GRANT CONNECT ON DATABASE %I TO identity_host_runtime, identity_worker_runtime, identity_readonly_ops',
            target_db);

          -- PostgreSQL 16+ requires a non-superuser admin (e.g. Azure azure_pg_admin) to hold
          -- temporary SET membership in identity_deployer to transfer public ownership or act as
          -- schema owner on reruns (password rotations), while preserving ADMIN option afterward.
          IF NOT is_super AND caller_role <> 'identity_deployer' THEN
            SELECT EXISTS (
              SELECT 1
              FROM pg_auth_members m
              JOIN pg_roles gr ON gr.oid = m.roleid
              JOIN pg_roles mr ON mr.oid = m.member
              WHERE gr.rolname = 'identity_deployer'
                AND mr.rolname = caller_role
                AND m.set_option
            ) INTO had_set_option;

            IF NOT had_set_option THEN
              EXECUTE format('GRANT identity_deployer TO %I WITH INHERIT FALSE, SET TRUE', caller_role);
            END IF;
          END IF;

          SELECT pg_get_userbyid(nspowner) INTO public_owner
          FROM pg_namespace
          WHERE nspname = 'public';

          IF public_owner <> 'identity_deployer' THEN
            EXECUTE 'ALTER SCHEMA public OWNER TO identity_deployer';
          END IF;

          -- Apply schema privileges as identity_deployer (the schema owner) so both initial runs
          -- and password-rotation reruns emit zero "no privileges were granted/revoked" warnings.
          SET LOCAL ROLE identity_deployer;
          GRANT USAGE, CREATE ON SCHEMA public TO identity_deployer;
          GRANT USAGE ON SCHEMA public TO identity_host_runtime, identity_worker_runtime, identity_readonly_ops;
          REVOKE CREATE ON SCHEMA public FROM PUBLIC, identity_host_runtime, identity_worker_runtime, identity_readonly_ops;
          RESET ROLE;

          IF NOT is_super AND caller_role <> 'identity_deployer' AND NOT had_set_option THEN
            EXECUTE format('REVOKE identity_deployer FROM %I GRANTED BY %I', caller_role, caller_role);
          END IF;
        END $$;
        """;

    public static async Task<int> BootstrapRolesAsync(IdentityDbContext dbContext)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        var deployerPw = await ResolveRequiredSecretAsync("identity--db-password--deployer", "IDENTITY_DEPLOYER_PASSWORD");
        var hostPw = await ResolveRequiredSecretAsync("identity--db-password--host", "IDENTITY_HOST_PASSWORD");
        var workerPw = await ResolveRequiredSecretAsync("identity--db-password--worker", "IDENTITY_WORKER_PASSWORD");
        var opsPw = await ResolveRequiredSecretAsync("identity--db-password--ops", "IDENTITY_OPS_PASSWORD");

        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = dataSource.CreateConnection();
        var warnings = new List<string>();
        conn.Notice += (_, e) =>
        {
            if (string.Equals(e.Notice.Severity, "WARNING", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add(e.Notice.MessageText);
            }
        };
        await conn.OpenAsync();
        await using var transaction = await conn.BeginTransactionAsync();
        await using var cmd = new NpgsqlCommand(BootstrapRolesSql, conn, transaction);
        cmd.Parameters.AddWithValue("deployer", deployerPw);
        cmd.Parameters.AddWithValue("host", hostPw);
        cmd.Parameters.AddWithValue("worker", workerPw);
        cmd.Parameters.AddWithValue("ops", opsPw);
        await cmd.ExecuteNonQueryAsync();
        if (warnings.Count > 0)
        {
            await transaction.RollbackAsync();
            throw new InvalidOperationException(
                $"Bootstrap rolled back due to unexpected PostgreSQL warnings: {string.Join("; ", warnings)}");
        }

        await transaction.CommitAsync();
        Console.WriteLine("Database roles bootstrapped successfully.");
        return 0;
    }

    public static async Task<int> ListSwitchesAsync(IdentityDbContext dbContext)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        var switches = await dbContext.FeatureSwitches
            .AsNoTracking()
            .OrderBy(x => x.Name)
            .ToListAsync();
        foreach (var item in switches)
        {
            Console.WriteLine($"{item.Name}={item.Enabled} (updated_by={item.UpdatedBy}, at={item.UpdatedAtUtc:O})");
        }

        return 0;
    }

    public static async Task<int> SetSwitchAsync(
        IdentityDbContext dbContext,
        string name,
        bool enabled,
        string reason)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        ArgumentNullException.ThrowIfNull(name);
        if (enabled && name.Trim() == FeatureSwitch.MfaCustomerMandatory
            && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("IDENTITY_MFA_RECOVERY_EVIDENCE_REF")))
        {
            Console.Error.WriteLine("Mandatory MFA activation requires reviewed lost-factor recovery evidence.");
            return 2;
        }

        var derivedActor = await ResolveAuthenticatedCliActorAsync(dbContext);
        var command = new UpdateFeatureSwitchCommand(name, enabled, derivedActor, reason);
        var validation = await new UpdateFeatureSwitchCommandValidator().ValidateAsync(command);
        if (!validation.IsValid)
        {
            foreach (var failure in validation.Errors)
            {
                Console.Error.WriteLine($"Validation error ({failure.PropertyName}): {failure.ErrorMessage}");
            }

            return 2;
        }

        var repo = new FeatureSwitchRepository(dbContext);
        var uow = new EfUnitOfWork(dbContext);
        var handler = new UpdateFeatureSwitchCommandHandler(repo, uow, TimeProvider.System);
        var result = await handler.HandleAsync(command, CancellationToken.None);

        if (result.IsError)
        {
            Console.Error.WriteLine($"Failed to update switch '{name}': {result.FirstError.Code} - {result.FirstError.Description}");
            return 1;
        }

        Console.WriteLine(
            $"Switch '{result.Value.Name}' set to {result.Value.Enabled} by '{result.Value.UpdatedBy}' (audited).");
        return 0;
    }

    public static async Task<int> ListClientsAsync(IdentityDbContext dbContext)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        var clients = await dbContext.ClientRegistrations
            .AsNoTracking()
            .OrderBy(x => x.Environment)
            .ThenBy(x => x.ClientId)
            .ToListAsync();
        foreach (var item in clients)
        {
            Console.WriteLine(
                $"{item.ClientId} ({item.Product}/{item.Platform}/{item.Environment}, {item.ClientType}, " +
                $"owner={item.Owner}, disabled={item.Disabled})");
        }

        return 0;
    }

    public static async Task<int> SetClientDisabledAsync(
        IdentityDbContext dbContext,
        string clientId,
        bool disabled,
        string reason)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(reason))
        {
            Console.Error.WriteLine("Both clientId and --reason are required.");
            return 2;
        }

        var actor = await ResolveAuthenticatedCliActorAsync(dbContext);
        var now = DateTimeOffset.UtcNow;
        var normalizedId = clientId.Trim();
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand(
            """
            WITH changed AS (
              UPDATE public.identity_client_registrations
              SET disabled = @disabled, service_retained_during_publication=false, updated_by = @actor, updated_at_utc = @now
              WHERE client_id = @client_id
                AND (@disabled OR management_authority='seed' OR EXISTS (
                  SELECT 1 FROM public.identity_registration_activations a
                  WHERE a.client_id=@client_id AND a.revision=identity_client_registrations.active_revision))
              RETURNING client_id
            ), audit AS (
              INSERT INTO public.account_audit (actor, method, outcome, recorded)
              SELECT NULL, 'client_registry', @outcome, @now FROM changed
            )
            SELECT EXISTS(
              SELECT 1 FROM changed CROSS JOIN LATERAL pg_notify('identity_client_registry_changed', client_id)
            );
            """,
            conn);
        cmd.Parameters.AddWithValue("disabled", disabled);
        cmd.Parameters.AddWithValue("actor", actor);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("client_id", normalizedId);
        cmd.Parameters.AddWithValue("outcome", disabled ? $"disable:{normalizedId}" : $"enable:{normalizedId}");
        if (await cmd.ExecuteScalarAsync() is not true)
        {
            Console.Error.WriteLine($"Client '{normalizedId}' was not found.");
            return 1;
        }

        Console.WriteLine($"Client '{normalizedId}' disabled={disabled} updated by '{actor}'.");
        return 0;
    }

    internal static async Task<string> ResolveAuthenticatedCliActorAsync(IdentityDbContext dbContext)
    {
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        await using var conn = await dataSource.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand("SELECT current_user", conn);
        var dbRole = Convert.ToString(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture)
            ?? "unknown";
        var executionRef = Environment.GetEnvironmentVariable("CONTAINER_APP_JOB_EXECUTION_NAME");
        if (string.IsNullOrWhiteSpace(executionRef))
        {
            executionRef = Environment.MachineName;
        }

        var combined = $"job:{dbRole}@{executionRef}";
        return combined.Length <= 120 ? combined : combined[..120];
    }

    public static string ResolveConnectionString(bool allowDesignTimeFallback)
    {
        var direct = Environment.GetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION");
        if (!string.IsNullOrWhiteSpace(direct))
        {
            return ApplySslModeIfConfigured(direct);
        }

        var secretName = Environment.GetEnvironmentVariable("IdentityPlatform__DatabaseConnectionSecretName");
        if (!string.IsNullOrWhiteSpace(secretName))
        {
            var resolved = ResolveFromKeyVaultAsync(secretName).GetAwaiter().GetResult();
            return ApplySslModeIfConfigured(resolved);
        }

        if (allowDesignTimeFallback)
        {
            return "Host=localhost;Port=5432;Database=sankrav_identity;Username=identity_deployer;Password=design-time-only";
        }

        throw new InvalidOperationException(
            "IDENTITY_MIGRATIONS_CONNECTION or IdentityPlatform__DatabaseConnectionSecretName is required.");
    }

    private static string ApplySslModeIfConfigured(string rawConnection)
    {
        var sslModeRaw = Environment.GetEnvironmentVariable("IdentityPlatform__DatabaseSslMode");
        if (string.IsNullOrWhiteSpace(sslModeRaw)
            || !Enum.TryParse<SslMode>(sslModeRaw, ignoreCase: true, out var parsed))
        {
            return rawConnection;
        }

        var builder = new NpgsqlConnectionStringBuilder(rawConnection)
        {
            SslMode = parsed,
        };
        return builder.ConnectionString;
    }

    private static async Task<string> ResolveRequiredSecretAsync(string keyVaultSecretName, string envVarName)
    {
        var fromEnv = Environment.GetEnvironmentVariable(envVarName);
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            return fromEnv;
        }

        return await ResolveFromKeyVaultAsync(keyVaultSecretName);
    }

    private static async Task<string> ResolveFromKeyVaultAsync(string secretName)
    {
        var vaultUri = Environment.GetEnvironmentVariable("SecretStore__KeyVaultUri");
        if (string.IsNullOrWhiteSpace(vaultUri))
        {
            throw new InvalidOperationException(
                $"Secret '{secretName}' requested but SecretStore__KeyVaultUri is not configured.");
        }

        var client = new SecretClient(new Uri(vaultUri, UriKind.Absolute), new DefaultAzureCredential());
        var store = new AzureKeyVaultSecretStore(client, "identity--health-probe");
        var result = await store.GetSecretAsync(secretName, CancellationToken.None);
        if (result.IsError)
        {
            throw new InvalidOperationException($"Failed to load secret '{secretName}' from Key Vault.");
        }

        return result.Value;
    }

    private static string ResolveGrantsScriptPath(string? overridePath)
    {
        if (!string.IsNullOrWhiteSpace(overridePath) && File.Exists(overridePath))
        {
            return overridePath;
        }

        var candidates = new[]
        {
            "/app/post-migration-grants.sql",
            Path.Combine(AppContext.BaseDirectory, "post-migration-grants.sql"),
            Path.Combine(Directory.GetCurrentDirectory(), "scripts", "db", "post-migration-grants.sql"),
        };

        foreach (var path in candidates)
        {
            if (File.Exists(path))
            {
                return path;
            }
        }

        throw new FileNotFoundException("Could not locate post-migration-grants.sql.");
    }

    public static async Task<int> ReplayEventsAsync(
        IdentityDbContext dbContext,
        string product,
        long fromPosition,
        long? toPosition)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        var actor = await ResolveAuthenticatedCliActorAsync(dbContext);
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        var store = new EventOutboxAdminStore(dataSource, TimeProvider.System);
        var result = await store.ReplayAsync(product, fromPosition, toPosition, actor, CancellationToken.None);
        if (result.IsError)
        {
            Console.Error.WriteLine($"Replay failed: {result.FirstError.Code} - {result.FirstError.Description}");
            return 1;
        }

        Console.WriteLine(
            $"Requeued {result.Value.RequeuedCount} outbox events for '{result.Value.Product}' from position {result.Value.FromPosition}.");
        return 0;
    }

    public static async Task<int> SetDeliveryControlAsync(
        IdentityDbContext dbContext,
        string scopeKind,
        string scopeKey,
        bool enabled,
        string reason)
    {
        ArgumentNullException.ThrowIfNull(dbContext);
        if (string.IsNullOrWhiteSpace(reason))
        {
            Console.Error.WriteLine("A non-empty --reason is required.");
            return 2;
        }

        var actor = await ResolveAuthenticatedCliActorAsync(dbContext);
        await using var dataSource = IdentityDbContextFactory.CreateSeparateDataSource(dbContext);
        var store = new EventOutboxAdminStore(dataSource, TimeProvider.System);
        var result = await store.SetDeliveryControlAsync(
            scopeKind,
            scopeKey,
            enabled,
            actor,
            reason,
            CancellationToken.None);
        if (result.IsError)
        {
            Console.Error.WriteLine($"Delivery control update failed: {result.FirstError.Code} - {result.FirstError.Description}");
            return 1;
        }

        var control = result.Value;
        Console.WriteLine(
            $"Delivery control {control.ScopeKind}:{control.ScopeKey} set to {control.Enabled} by {control.UpdatedBy}.");
        return 0;
    }
}
