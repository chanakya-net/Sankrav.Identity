using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Sankrav.Identity.Infrastructure.Accounts;

public sealed class AccountCleanup(IServiceScopeFactory scopes, TimeProvider clock) : BackgroundService
{
    private const string Cleanup = """
        WITH cancellations AS (
          DELETE FROM identity_invitation_cancellation WHERE ctid IN (
            SELECT ctid FROM identity_invitation_cancellation WHERE expires<=@now ORDER BY expires LIMIT 500 FOR UPDATE SKIP LOCKED)
        ), invites AS (
          DELETE FROM identity_invitation WHERE id IN (
            SELECT id FROM identity_invitation WHERE expires<=@now ORDER BY expires LIMIT 500 FOR UPDATE SKIP LOCKED)
        ), receipts AS (
          DELETE FROM identity_invitation_mail WHERE id IN (
            SELECT id FROM identity_invitation_mail WHERE expires<=@now ORDER BY expires LIMIT 500 FOR UPDATE SKIP LOCKED)
        ), stale AS (
          SELECT id FROM account_challenge WHERE expires<=@now ORDER BY expires LIMIT 500 FOR UPDATE SKIP LOCKED
        ), proofs AS (
          DELETE FROM account_challenge WHERE id IN (SELECT id FROM stale) RETURNING contact,purpose
        ), abandoned AS (
          UPDATE account_contact c SET state='retired',revision=c.revision+1
          WHERE c.state='pending' AND c.id IN (SELECT contact FROM proofs WHERE purpose='Change')
            AND NOT EXISTS (SELECT FROM account_challenge h WHERE h.actor=c.actor AND h.consumed IS NULL
              AND h.purpose='Change' AND h.expires>@now AND h.contact=c.id)
        ), counters AS (
          DELETE FROM account_limit WHERE bucket IN (
            SELECT bucket FROM account_limit WHERE until_at<=@now AND bucket<>'dispatch:sms'
            ORDER BY until_at LIMIT 500 FOR UPDATE SKIP LOCKED)
        )
        DELETE FROM account_delivery WHERE id IN (
          SELECT id FROM account_delivery WHERE expires<=@now ORDER BY expires LIMIT 500 FOR UPDATE SKIP LOCKED)
        """;

    public async Task SweepAsync(CancellationToken token)
    {
        await using var scope = scopes.CreateAsyncScope();
        var database = scope.ServiceProvider.GetRequiredService<NpgsqlDataSource>();
        await using var cmd = database.CreateCommand(Cleanup);
        cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
        await cmd.ExecuteNonQueryAsync(token);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await SweepAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException
                || (ex is OperationCanceledException && !stoppingToken.IsCancellationRequested))
            {
                AccountRuntime.Record("cleanup", "unavailable");
            }
        }
    }
}
