using Sankrav.Identity.Application.Accounts;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Delivery;

public sealed class AccountDelivery(
    NpgsqlDataSource database,
    AccountSecrets secrets,
    DeliveryOutboxProcessor transport,
    IOptions<DeliveryOptions> delivery,
    IOptions<AccountOptions> settings,
    TimeProvider clock) : IDeliveryOutboxProcessor
{
    private const string Claim = """
        WITH ready AS (
          SELECT id,sms,due FROM account_delivery WHERE due<=@now AND expires>@now AND (NOT sms OR (@sms AND
            EXISTS(SELECT FROM identity_feature_switches WHERE name='sms_delivery' AND enabled)))
          ORDER BY due LIMIT @size FOR UPDATE SKIP LOCKED
        ), budget AS MATERIALIZED (
          SELECT CASE WHEN until_at<=@now THEN 0 ELSE hits END AS spent FROM account_sms_budget
          WHERE EXISTS(SELECT FROM ready WHERE sms) FOR UPDATE
        ), selected AS MATERIALIZED (
          SELECT id FROM ready WHERE NOT sms
          UNION ALL
          (SELECT id FROM ready WHERE sms ORDER BY due
            LIMIT coalesce((SELECT greatest(0,@cap-spent) FROM budget),0))
        ), reserved AS (
          UPDATE account_sms_budget SET until_at=@tomorrow,hits=spent+(
            SELECT count(*) FROM selected JOIN ready USING(id) WHERE sms)
          FROM budget
        )
        UPDATE account_delivery d SET lease=@lease,due=@until,attempts=attempts+1 FROM selected
          WHERE selected.id=d.id RETURNING d.id,d.sms,d.payload,d.attempts,d.expires,
          EXISTS(SELECT FROM identity_invitation_mail m WHERE m.id=d.id)
        """;
    private const string Finish = """
        WITH results AS (SELECT * FROM unnest(@ids,@done,@started) AS result(id,done,started)),
        retries AS (
          UPDATE account_delivery d SET lease=NULL,
            due=CASE WHEN r.started THEN @retry ELSE @now END,
            attempts=CASE WHEN r.started THEN attempts ELSE greatest(0,attempts-1) END
          FROM results r
          WHERE d.id=r.id AND d.lease=@lease AND NOT r.done
        ), finished AS (
          DELETE FROM account_delivery d USING results r WHERE d.id=r.id AND d.lease=@lease AND r.done RETURNING d.id
        )
        UPDATE identity_invitation_mail m SET outcome=CASE WHEN m.id=ANY(@sent) THEN 'Submitted' ELSE 'Failed' END
        FROM finished f WHERE m.id=f.id
        """;

    private sealed record Item(Guid Id, bool Sms, byte[] Payload, int Attempts, DateTimeOffset Expires, bool Invitation);

    public async Task<int> ProcessPendingBatchAsync(int batchSize, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var lease = Guid.NewGuid();
        var items = new List<Item>();
        await using (var cmd = database.CreateCommand(Claim))
        {
            cmd.Parameters.AddWithValue("now", now);
            cmd.Parameters.AddWithValue("sms", settings.Value.SmsEnabled);
            cmd.Parameters.AddWithValue("cap", settings.Value.SmsPerDay);
            cmd.Parameters.AddWithValue("tomorrow", now.UtcDateTime.Date.AddDays(1));
            cmd.Parameters.AddWithValue("size", Math.Clamp(batchSize, 1, 50));
            cmd.Parameters.AddWithValue("lease", lease);
            cmd.Parameters.AddWithValue("until", now.AddMinutes(2));
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                items.Add(new Item(
                    reader.GetGuid(0),
                    reader.GetBoolean(1),
                    reader.GetFieldValue<byte[]>(2),
                    reader.GetInt32(3),
                    reader.GetFieldValue<DateTimeOffset>(4),
                    reader.GetBoolean(5)));
            }
        }

        if (items.Count == 0)
        {
            return 0;
        }

        var done = new bool[items.Count];
        var delivered = new bool[items.Count];
        var started = new bool[items.Count];
        var parallel = new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = cancellationToken };
        try
        {
            await Parallel.ForEachAsync(Enumerable.Range(0, items.Count), parallel, async (index, token) =>
            {
                token.ThrowIfCancellationRequested();
                started[index] = true;
                var item = items[index];
                var sent = await DispatchAsync(item, token);
                delivered[index] = sent;
                done[index] = sent || item.Attempts >= 4;
                (sent ? IdentityTelemetry.DeliverySentCounter : IdentityTelemetry.DeliveryFailedCounter).Add(1);
            });
        }
        finally
        {
            // Parallel.ForEachAsync has joined active sends. Persist known outcomes even during shutdown.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await using var result = database.CreateCommand(Finish);
            result.Parameters.AddWithValue("ids", items.Select(x => x.Id).ToArray());
            result.Parameters.AddWithValue("done", done);
            result.Parameters.AddWithValue("sent", items.Where((_, i) => delivered[i]).Select(x => x.Id).ToArray());
            result.Parameters.AddWithValue("started", started);
            result.Parameters.AddWithValue("lease", lease);
            result.Parameters.AddWithValue("retry", now.AddSeconds(30));
            result.Parameters.AddWithValue("now", now);
            await result.ExecuteNonQueryAsync(cleanup.Token);
        }

        return items.Count;
    }

    private async Task<bool> DispatchAsync(Item item, CancellationToken token)
    {
        try
        {
            var now = clock.GetUtcNow();
            var policy = delivery.Value;
            var (recipient, body) = secrets.Open(item.Payload);
            if (now >= item.Expires || !policy.ForwardToExternalSinks)
            {
                return false;
            }

            var id = item.Id.ToString("N");
            var subject = item.Invitation ? "Your Sankrav invitation" : "Your Sankrav account";
            var message = item.Sms
                ? DeliveryMessage.CreateSms(recipient, body, id, now)
                : DeliveryMessage.CreateEmail(recipient, subject, body, id, now);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            return !message.IsError && await transport.DispatchAsync(message.Value, timeout.Token, item.Invitation);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return false;
        }
    }
}
