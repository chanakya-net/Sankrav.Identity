using Npgsql;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class MfaSwitchConcurrencyTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task ConcurrentSwitchChangesCannotStrandUnenrolledAccounts()
    {
        var db = await fixture.CreateMigratedDatabaseAsync();
        await using var source = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        await using var first = await source.OpenConnectionAsync();
        await using var tx = await first.BeginTransactionAsync();
        await using var mandatory = first.CreateCommand();
        mandatory.CommandText = "UPDATE identity_feature_switches SET enabled=true WHERE name='mfa_customer_mandatory'";
        Assert.Equal(1, await mandatory.ExecuteNonQueryAsync());
        await using var disable = source.CreateCommand("""
            UPDATE identity_feature_switches SET enabled=false WHERE name='mfa_enrollment_available'
            """);
        var other = disable.ExecuteNonQueryAsync();
        await tx.CommitAsync();
        var failure = await Assert.ThrowsAsync<PostgresException>(async () => await other);
        Assert.Equal(PostgresErrorCodes.UniqueViolation, failure.SqlState);
        Assert.Equal("ux_mandatory_mfa_requires_enrollment", failure.ConstraintName);
        await using var read = source.CreateCommand("""
            SELECT enabled FROM identity_feature_switches WHERE name='mfa_enrollment_available'
            """);
        Assert.True((bool)(await read.ExecuteScalarAsync())!);
    }
}
