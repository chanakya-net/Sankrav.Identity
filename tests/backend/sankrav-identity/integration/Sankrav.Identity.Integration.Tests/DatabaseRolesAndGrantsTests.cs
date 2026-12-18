using Npgsql;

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
    public async Task WorkerRuntimeRole_AllowsDeliveryAndSwitches_AndDeniesCredentialsAndDdl()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();

        await using var conn = new NpgsqlConnection(db.WorkerRuntimeConnectionString);
        await conn.OpenAsync();

        await using (var readSwitches = new NpgsqlCommand("SELECT count(*) FROM public.identity_feature_switches", conn))
        {
            var count = Convert.ToInt64(await readSwitches.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
            Assert.Equal(4, count);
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
            Assert.Equal(6L, reader.GetInt64(1));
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
}
