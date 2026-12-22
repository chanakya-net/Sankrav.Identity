using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Publishing;

internal sealed class ApplicationTestStore(
    NpgsqlDataSource database,
    IOptions<SessionsEventsOptions> events,
    TimeProvider clock) : IApplicationTests
{
    // A failed sign-in result belongs to the previous test until Publisher clears it.
    private const string Unused = """
        FROM public.identity_application_tests t
        JOIN public.identity_bindings b ON b.candidate_id=t.draft_id AND b.active AND b.smoke IS DISTINCT FROM false
        WHERE t.ticket=@ticket AND t.account_id IS NULL AND t.finished_at IS NULL AND t.expires_at>now()
          AND t.created_at>now()-interval '10 minutes'
        """;

    private const string ClaimSql = $"""
        WITH test AS (
          SELECT t.id {Unused} FOR UPDATE OF t
        ), account AS (
          INSERT INTO public."AspNetUsers" ("Id","UserName","NormalizedUserName","Email","NormalizedEmail","EmailConfirmed",
            "PhoneNumberConfirmed","TwoFactorEnabled","LockoutEnabled","AccessFailedCount","SecurityStamp","ConcurrencyStamp",
            display_name,"Language","Status",created_at_utc,"UpdatedAtUtc","PolicyAcceptedAtUtc")
          SELECT @actor,upper(@email),upper(@email),@email,upper(@email),true,false,false,true,0,@stamp,@stamp,
            'Identity test user','en-IN','active',@now,@now,@now FROM test
          RETURNING "Id",security_revision
        ), opened AS (
          UPDATE public.identity_application_tests t SET account_id=a."Id",opened_at=now() FROM account a,test
          WHERE t.id=test.id RETURNING t.client_id
        ), audit AS (
          INSERT INTO public.account_audit(actor,method,outcome,recorded) SELECT "Id",'application_test','created',@now FROM account
        )
        SELECT a.security_revision,o.client_id FROM account a CROSS JOIN opened o
        """;

    private const string FactsSql = """
        SELECT t.expires_at<=now(), b.candidate_id IS NOT NULL, u."Status", b.smoke,
          EXISTS(SELECT FROM public.identity_session_client_bindings s
            WHERE s.subject=t.account_id AND s.client_id=t.client_id),
          EXISTS(SELECT FROM public.identity_product_links l WHERE l.actor=t.account_id AND l.product=t.product),
          e.status, coalesce(p.event_confirmation,false) AND NOT EXISTS(
            SELECT FROM public.identity_event_applications a WHERE a.event_id=e.id), t.account_id
        FROM public.identity_application_tests t
        LEFT JOIN public."AspNetUsers" u ON u."Id"=t.account_id
        LEFT JOIN public.identity_bindings b ON b.candidate_id=t.draft_id AND b.active
        LEFT JOIN public.identity_products p ON p.product=t.product
        LEFT JOIN LATERAL (
          SELECT o.id,o.status FROM public.identity_event_outbox o
          WHERE o.product=t.product AND o.actor=t.account_id AND o.event_type='AccountClosed'
          ORDER BY o.stream_position DESC LIMIT 1) e ON true
        WHERE t.id=$1 AND t.finished_at IS NULL
        FOR UPDATE OF t SKIP LOCKED
        """;

    // Closing starts the last step, so give the message its own time to arrive.
    private const string RecordSql = """
        UPDATE public.identity_application_tests SET
          signed_in_at=CASE WHEN $2 THEN coalesce(signed_in_at,now()) END,
          reported_at=CASE WHEN $3 THEN coalesce(reported_at,now()) END,
          linked_at=CASE WHEN $4 THEN coalesce(linked_at,now()) END,
          closed_at=CASE WHEN $5 THEN coalesce(closed_at,now()) ELSE closed_at END,
          expires_at=CASE WHEN $5 AND closed_at IS NULL THEN greatest(expires_at,now()+interval '10 minutes') ELSE expires_at END,
          delivered_at=CASE WHEN $6 THEN coalesce(delivered_at,now()) END,
          passed=$7,failure=$8,finished_at=CASE WHEN $7::boolean IS NULL THEN NULL ELSE now() END
        WHERE id=$1
        """;

    public async Task<string?> FindClientAsync(string ticket, CancellationToken ct)
    {
        await using var cmd = database.CreateCommand("SELECT t.client_id " + Unused);
        cmd.Parameters.AddWithValue("ticket", Hash(ticket));
        return await cmd.ExecuteScalarAsync(ct) as string;
    }

    public async Task<TestAccount?> ClaimAsync(string ticket, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        await using var cmd = database.CreateCommand(ClaimSql);
        cmd.Parameters.AddWithValue("ticket", Hash(ticket));
        cmd.Parameters.AddWithValue("actor", id);
        cmd.Parameters.AddWithValue("email", $"test-{id:N}{ApplicationTestPolicy.EmailDomain}");
        cmd.Parameters.AddWithValue("stamp", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        cmd.Parameters.AddWithValue("now", clock.GetUtcNow());
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? new TestAccount(id, reader.GetInt64(0), reader.GetString(1)) : null;
    }

    public async Task<bool> AdmitsAsync(string clientId, Guid accountId, CancellationToken ct)
    {
        await using var cmd = database.CreateCommand("""
            SELECT EXISTS(SELECT FROM public.identity_application_tests
              WHERE account_id=$1 AND client_id=$2 AND finished_at IS NULL AND expires_at>now())
            """);
        cmd.Parameters.AddWithValue(accountId);
        cmd.Parameters.AddWithValue(clientId);
        return await cmd.ExecuteScalarAsync(ct) is true;
    }

    public async Task<int> AdvanceAsync(CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        var open = await OpenTestsAsync(connection, ct);
        foreach (var id in open)
        {
            await using var transaction = await connection.BeginTransactionAsync(ct);
            await AdvanceOneAsync(connection, id, ct);
            await transaction.CommitAsync(ct);
        }

        return open.Count;
    }

    private static async Task<List<Guid>> OpenTestsAsync(NpgsqlConnection connection, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT id FROM public.identity_application_tests WHERE finished_at IS NULL ORDER BY created_at LIMIT 50";
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var open = new List<Guid>();
        while (await reader.ReadAsync(ct))
        {
            open.Add(reader.GetGuid(0));
        }

        return open;
    }

    private async Task AdvanceOneAsync(NpgsqlConnection connection, Guid id, CancellationToken ct)
    {
        if (await LockTestAsync(connection, id, ct) is not var (facts, account))
        {
            return;
        }

        var decision = ApplicationTestPolicy.Next(facts);
        var ends = decision.Step is ApplicationTestStep.CloseAccount or ApplicationTestStep.Fail;
        if (ends && account is { } owner && facts.AccountStatus != "closed")
        {
            await CloseAccountAsync(connection, owner, ct);
        }

        await RecordAsync(connection, id, facts, decision, ct);
    }

    private static async Task<(ApplicationTestFacts Facts, Guid? Account)?> LockTestAsync(
        NpgsqlConnection connection, Guid id, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = FactsSql;
        cmd.Parameters.AddWithValue(id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return null;
        }

        var facts = new ApplicationTestFacts(
            r.GetBoolean(0),
            r.GetBoolean(1),
            r.IsDBNull(2) ? null : r.GetString(2),
            r.GetBoolean(4),
            r.IsDBNull(3) ? null : r.GetBoolean(3))
        {
            Linked = r.GetBoolean(5),
            Delivery = r.IsDBNull(6) ? null : r.GetString(6),
            AwaitsConfirmation = r.GetBoolean(7),
        };
        return (facts, r.IsDBNull(8) ? null : r.GetGuid(8));
    }

    private async Task CloseAccountAsync(NpgsqlConnection connection, Guid account, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = CredentialWriter.SignOutEverywhereSql;
        var close = LifecycleCommand.Close(account, "test finished", "application-test");
        LifecycleCommand.BindTransition(cmd, close, clock.GetUtcNow(), events.Value.TombstoneRetention);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task RecordAsync(
        NpgsqlConnection connection, Guid id, ApplicationTestFacts facts, ApplicationTestDecision decision, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = RecordSql;
        bool? passed = decision.Step switch
        {
            ApplicationTestStep.Pass => true,
            ApplicationTestStep.Fail => false,
            _ => null,
        };
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(facts.SignedIn);
        // The registration keeps its first result, so an earlier test may already have set it.
        cmd.Parameters.AddWithValue(facts is { SignedIn: true, Reported: true });
        cmd.Parameters.AddWithValue(facts.Linked);
        cmd.Parameters.AddWithValue(facts.AccountStatus == "closed" || decision.Step == ApplicationTestStep.CloseAccount);
        cmd.Parameters.AddWithValue(facts.Delivery == "delivered");
        cmd.Parameters.AddWithValue(NpgsqlDbType.Boolean, (object?)passed ?? DBNull.Value);
        cmd.Parameters.AddWithValue(NpgsqlDbType.Text, (object?)decision.Failure ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static byte[] Hash(string ticket) => SHA256.HashData(Encoding.UTF8.GetBytes(ticket));
}
