using Microsoft.EntityFrameworkCore;
using Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;
using Sankrav.Identity.Domain.Common.Errors;
using Npgsql;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class DatabaseRolesAndGrantsTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task HostRuntimeRole_AllowsDmlAndReadOnlyHistory_AndDeniesDdlAndHistoryWrites()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();

        await using var conn = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await conn.OpenAsync();

        await using (var readHistory = new NpgsqlCommand("SELECT count(*) FROM public.\"__EFMigrationsHistory\"", conn))
        {
            var count = Convert.ToInt64(await readHistory.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
            Assert.True(count >= 1);
        }

        await using (var readUsers = new NpgsqlCommand("SELECT count(*) FROM public.\"AspNetUsers\"", conn))
        {
            var count = Convert.ToInt64(await readUsers.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
            Assert.Equal(3, count);
        }

        var ddlEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var createTable = new NpgsqlCommand("CREATE TABLE public.forbidden_ddl (id int)", conn);
            await createTable.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ddlEx.SqlState);

        var historyWriteEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var insertHistory = new NpgsqlCommand(
                "INSERT INTO public.\"__EFMigrationsHistory\" (\"MigrationId\", \"ProductVersion\") VALUES ('fake', '11.0.1')",
                conn);
            await insertHistory.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", historyWriteEx.SqlState);

        // Append-only audit history: Host cannot update or delete audit rows (Finding 11).
        var auditUpdateEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var updateAudit = new NpgsqlCommand(
                "UPDATE public.identity_feature_switch_audits SET reason = 'tampered'",
                conn);
            await updateAudit.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", auditUpdateEx.SqlState);

        var auditDeleteEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var deleteAudit = new NpgsqlCommand(
                "DELETE FROM public.identity_feature_switch_audits",
                conn);
            await deleteAudit.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", auditDeleteEx.SqlState);

        var keyDeleteEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var deleteKeys = new NpgsqlCommand(
                "DELETE FROM public.identity_key_references",
                conn);
            await deleteKeys.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", keyDeleteEx.SqlState);
    }

    [Fact]
    public async Task ConcurrentSwitchChange_WithOriginalValueRestored_RejectsStaleWriteAndAudit()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var options = new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(db.HostRuntimeConnectionString).Options;
        await using var first = new IdentityDbContext(options);
        await using var second = new IdentityDbContext(options);
        var stale = new FeatureSwitchRepository(first);
        var current = new FeatureSwitchRepository(second);
        var switchName = FeatureSwitch.SmsDelivery;
        var original = (await stale.FindByNameAsync(switchName, default))!.Enabled;
        var competing = new UpdateFeatureSwitchCommandHandler(current, new EfUnitOfWork(second), TimeProvider.System);
        foreach (var value in new[] { !original, original })
        {
            var result = await competing.HandleAsync(new(switchName, value, "other", "concurrent change"), default);
            Assert.False(result.IsError);
        }

        var update = new UpdateFeatureSwitchCommandHandler(stale, new EfUnitOfWork(first), TimeProvider.System);
        var rejection = await update.HandleAsync(new(switchName, original, "stale", "write"), default);
        Assert.Equal(Errors.FeatureSwitch.Changed, rejection.FirstError);
        Assert.Equal(2, await second.FeatureSwitchAudits.CountAsync());
    }

    [Fact]
    public async Task ExpiredLease_CannotOverwriteAnotherWorkersDelivery()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        var now = DateTimeOffset.UtcNow;
        var row = DeliveryMessage.CreateEmail("local@sankrav.test", "test", "test", "test", now).Value;
        await using (var host = new IdentityDbContext(new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(db.HostRuntimeConnectionString).Options))
        {
            host.DeliveryMessages.Add(row);
            await host.SaveChangesAsync();
        }

        var options = new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql(db.WorkerRuntimeConnectionString).Options;
        await using var first = new IdentityDbContext(options);
        var expired = await first.DeliveryMessages.SingleAsync();
        Assert.True(expired.TryMarkInProgress(now.AddMinutes(2)));
        await first.SaveChangesAsync();
        await using var second = new IdentityDbContext(options);
        var current = await second.DeliveryMessages.SingleAsync();
        Assert.True(current.TryMarkInProgress(now.AddMinutes(5)));
        await second.SaveChangesAsync();
        current.MarkDelivered(now.AddMinutes(3));
        await second.SaveChangesAsync();

        expired.RecordAttemptFailure(now.AddMinutes(4));
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() => first.SaveChangesAsync());
        Assert.NotNull((await second.DeliveryMessages.AsNoTracking().SingleAsync()).DeliveredAtUtc);
    }

    [Fact]
    public async Task RuntimeAndOperationsRoles_DenyAccessOutsideExplicitGrants()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var deployer = new NpgsqlConnection(db.DeployerConnectionString);
        await deployer.OpenAsync();
        await using var create = new NpgsqlCommand("CREATE TABLE public.new_private_data(id integer)", deployer);
        await create.ExecuteNonQueryAsync();

        await using var worker = new NpgsqlConnection(db.WorkerRuntimeConnectionString);
        await worker.OpenAsync();
        await AssertDeniedAsync(worker, "INSERT INTO identity_delivery_sink_messages DEFAULT VALUES");
        await AssertDeniedAsync(worker, "DELETE FROM identity_delivery_sink_messages");
        await AssertDeniedAsync(worker, "SELECT * FROM \"AspNetUserTokens\"");
        await AssertDeniedAsync(worker, "SELECT * FROM \"AspNetUserLogins\"");
        await AssertDeniedAsync(worker, "SELECT * FROM identity_key_references");
        await AssertDeniedAsync(worker, "UPDATE identity_feature_switches SET enabled=false");
        await AssertDeniedAsync(worker, "SELECT * FROM \"OpenIddictApplications\"");
        await AssertDeniedAsync(worker, "SELECT * FROM \"OpenIddictAuthorizations\"");
        await AssertDeniedAsync(worker, "SELECT * FROM \"OpenIddictTokens\"");

        await using var operations = new NpgsqlConnection(db.ReadOnlyOpsConnectionString);
        await operations.OpenAsync();
        await AssertDeniedAsync(operations, "SELECT recipient FROM identity_delivery_sink_messages");
        await AssertDeniedAsync(operations, "SELECT payload FROM account_delivery");
        await AssertDeniedAsync(operations, "CREATE TABLE public.ops_denied(id integer)");
        await using var host = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await host.OpenAsync();
        await AssertDeniedAsync(host, "SELECT * FROM new_private_data");
    }

    private static async Task AssertDeniedAsync(NpgsqlConnection conn, string sql)
    {
        await using var cmd = new NpgsqlCommand(sql, conn);
        var denied = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, denied.SqlState);
    }

    [Fact]
    public async Task WorkerRuntimeRole_AllowsDeliveryAndSwitches_AndDeniesCredentialsAndDdl()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();

        await using var conn = new NpgsqlConnection(db.WorkerRuntimeConnectionString);
        await conn.OpenAsync();

        await using (var readSwitches = new NpgsqlCommand("SELECT count(*) FROM public.identity_feature_switches", conn))
        {
            var count = Convert.ToInt64(await readSwitches.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
            Assert.Equal(8, count);
        }

        foreach (var forbiddenTable in new[] { "account_factor", "account_recovery_code", "identity_provider_sessions" })
        {
            var denied = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using var read = new NpgsqlCommand($"SELECT count(*) FROM public.{forbiddenTable}", conn);
                await read.ExecuteScalarAsync();
            });
            Assert.Equal("42501", denied.SqlState);
        }

        var usersDenied = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var readUsers = new NpgsqlCommand("SELECT count(*) FROM public.\"AspNetUsers\"", conn);
            await readUsers.ExecuteScalarAsync();
        });
        Assert.Equal("42501", usersDenied.SqlState);

        var keysDenied = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var readKeys = new NpgsqlCommand("SELECT count(*) FROM public.\"DataProtectionKeys\"", conn);
            await readKeys.ExecuteScalarAsync();
        });
        Assert.Equal("42501", keysDenied.SqlState);

        var ddlDenied = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var ddl = new NpgsqlCommand("CREATE TABLE public.worker_ddl (id int)", conn);
            await ddl.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ddlDenied.SqlState);
    }

    [Fact]
    public async Task ReadOnlyOpsRole_ReadsAggregateViewOnly_AndDeniesPiiAndWrites()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();

        await using var conn = new NpgsqlConnection(db.ReadOnlyOpsConnectionString);
        await conn.OpenAsync();

        const string summarySql = "SELECT total_accounts, registered_clients FROM public.identity_ops_health_summary";
        await using (var readSummary = new NpgsqlCommand(summarySql, conn))
        await using (var reader = await readSummary.ExecuteReaderAsync())
        {
            Assert.True(await reader.ReadAsync());
            Assert.Equal(3L, reader.GetInt64(0));
            Assert.Equal(9L, reader.GetInt64(1));
        }

        var usersDenied = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var readUsers = new NpgsqlCommand("SELECT \"Email\" FROM public.\"AspNetUsers\"", conn);
            await readUsers.ExecuteScalarAsync();
        });
        Assert.Equal("42501", usersDenied.SqlState);

        var switchesDenied = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var update = new NpgsqlCommand("UPDATE public.identity_feature_switches SET enabled = false", conn);
            await update.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", switchesDenied.SqlState);
    }

    [Fact]
    public async Task Stage6Tables_EnforceLeastPrivilegeAcrossHostWorkerAndReadOnlyRoles()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();

        await using var host = new NpgsqlConnection(db.HostRuntimeConnectionString);
        await host.OpenAsync();
        await AssertDeniedAsync(host, "DELETE FROM public.identity_event_outbox");
        await AssertDeniedAsync(host, "DELETE FROM public.identity_session_tombstones");
        await AssertDeniedAsync(host, "DELETE FROM public.identity_signal_receipts");
        await AssertDeniedAsync(host, "DELETE FROM public.identity_event_key_references");

        await using var worker = new NpgsqlConnection(db.WorkerRuntimeConnectionString);
        await worker.OpenAsync();
        await AssertDeniedAsync(worker, "SELECT count(*) FROM public.identity_product_links");
        await AssertDeniedAsync(worker, "SELECT count(*) FROM public.identity_signal_receipts");
        await AssertDeniedAsync(worker, "SELECT count(*) FROM public.identity_product_stream_counters");
        await AssertDeniedAsync(worker, "UPDATE public.identity_session_tombstones SET retain_until_utc = now()");
        await AssertDeniedAsync(worker, "UPDATE public.identity_delivery_controls SET enabled = false");
        await AssertDeniedAsync(worker, "UPDATE public.identity_event_key_references SET state = 'Retired'");

        await using var ops = new NpgsqlConnection(db.ReadOnlyOpsConnectionString);
        await ops.OpenAsync();
        await AssertDeniedAsync(ops, "DELETE FROM public.identity_event_outbox");
        await AssertDeniedAsync(ops, "UPDATE public.identity_delivery_controls SET enabled = false");
    }
}
