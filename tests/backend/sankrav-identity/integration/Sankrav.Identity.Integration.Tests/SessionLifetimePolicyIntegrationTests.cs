using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class SessionLifetimePolicyIntegrationTests(SharedPostgresFixture fixture)
{
    [Fact]
    public async Task StricterGenerationExpiresExistingSessionAndLooserGenerationCannotReviveIt()
    {
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true);
        await using var source = NpgsqlDataSource.Create(db.HostRuntimeConnectionString);
        var status = new StatusQueryStore(source, Options.Create(new SessionsEventsOptions()), TimeProvider.System);
        var actor = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString,
            new Stage6StatusAndSignalsIntegrationTests.SessionSeed(actor, "old-session", "retail-web-local", "retail", 1));
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE public.identity_provider_sessions SET created_at_utc=now()-interval '3 hours'
              WHERE session_id='old-session'
            """;
        await command.ExecuteNonQueryAsync();
        var bindings = new[] { new Binding(actor.ToString("D"), "old-session") };
        Assert.True((await status.QueryAsync("retail", bindings, default)).Value.Items[0].Active);

        command.CommandText = """
            INSERT INTO public.identity_session_lifetime_policy(max_age_hours,effective_at)
              VALUES (1,now()-interval '10 minutes')
            """;
        await command.ExecuteNonQueryAsync();
        Assert.False((await status.QueryAsync("retail", bindings, default)).Value.Items[0].Active);

        command.CommandText = """
            INSERT INTO public.identity_session_lifetime_policy(max_age_hours,effective_at)
              VALUES (2160,now()-interval '5 minutes')
            """;
        await command.ExecuteNonQueryAsync();
        Assert.False((await status.QueryAsync("retail", bindings, default)).Value.Items[0].Active);

        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString,
            new Stage6StatusAndSignalsIntegrationTests.SessionSeed(actor, "new-session", "retail-web-local", "retail", 1));
        var newBinding = new[] { new Binding(actor.ToString("D"), "new-session") };
        var sweeper = new SessionExpirySweeper(source, Options.Create(new SessionsEventsOptions()), TimeProvider.System);
        Assert.Equal(1, (await sweeper.ExpireDueSessionsAsync(default)).Value);
        Assert.Equal(0, (await sweeper.ExpireDueSessionsAsync(default)).Value);
        command.CommandText = """
            SELECT count(*) FROM identity_event_outbox e JOIN identity_session_tombstones t ON e.logout_sid=t.session_id
            WHERE e.event_type='SessionRevoked' AND t.session_id='old-session'
            """;
        Assert.Equal(1L, await command.ExecuteScalarAsync());
        Assert.True((await status.QueryAsync("retail", newBinding, default)).Value.Items[0].Active);
    }
}
