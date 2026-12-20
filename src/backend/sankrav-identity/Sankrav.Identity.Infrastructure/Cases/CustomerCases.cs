using Npgsql;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Infrastructure.Events;

namespace Sankrav.Identity.Infrastructure.Cases;

public sealed record CustomerCase(Guid Id, string Kind, long Version, string State);

public sealed class CustomerCases(NpgsqlDataSource database, TimeProvider clock)
{
    public async Task<IReadOnlyList<CustomerCase>> ReadAsync(Guid actor, CancellationToken ct)
    {
        await using var cmd = database.CreateCommand("""
            SELECT id,kind,version,state FROM identity_cases
            WHERE actor=$1 AND state NOT IN ('withdrawn','rejected','closed') ORDER BY created_at,id
            """);
        cmd.Parameters.AddWithValue(actor);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var cases = new List<CustomerCase>();
        while (await reader.ReadAsync(ct))
        {
            cases.Add(new CustomerCase(reader.GetGuid(0), reader.GetString(1), reader.GetInt64(2), reader.GetString(3)));
        }
        return cases;
    }

    public async Task<bool> SubmitAsync(AuthenticatedCookieState session, string kind, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (kind is not ("closure" or "lost_factor"))
        {
            return false;
        }
        var now = clock.GetUtcNow();
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        if (!await LockActorAsync(connection, session, now, ct))
        {
            return false;
        }
        await SupersedeStaleCasesAsync(connection, session.AccountId, session.SecurityRevision, kind, now, ct);
        var id = Guid.NewGuid();
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
            VALUES ($1,$2,$3,'pending',$4,$5,$5)
            ON CONFLICT (actor,kind) WHERE state NOT IN ('withdrawn','rejected','closed') DO NOTHING
            """;
        insert.Parameters.AddWithValue(id);
        insert.Parameters.AddWithValue(session.AccountId);
        insert.Parameters.AddWithValue(kind);
        insert.Parameters.AddWithValue(session.SecurityRevision);
        insert.Parameters.AddWithValue(now);
        if (await insert.ExecuteNonQueryAsync(ct) == 1 && kind == "closure")
        {
            await RecordDependenciesAsync(connection, session.AccountId, id, now, null, ct);
        }
        await transaction.CommitAsync(ct);
        return true;
    }

    public async Task<bool> RequiresRecoveryEnrollmentAsync(Guid actor, long revision, CancellationToken ct)
    {
        await using var cmd = database.CreateCommand("""
            SELECT 1 FROM identity_mfa_recovery_requirements r JOIN "AspNetUsers" u ON u."Id"=r.actor
            WHERE r.actor=$1 AND r.security_revision=$2 AND u.security_revision=$2
                AND u."Status"='active' AND u."TwoFactorEnabled"
                AND NOT EXISTS (SELECT 1 FROM account_factor f WHERE f.actor=r.actor AND f.state='active')
            """);
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(revision);
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }

    public async Task SubmitPendingRecoveryAsync(Guid actor, long revision, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT 1 FROM "AspNetUsers" WHERE "Id"=$1 AND security_revision=$2
                AND "Status"='active' AND "TwoFactorEnabled" FOR UPDATE
            """;
        command.Parameters.AddWithValue(actor);
        command.Parameters.AddWithValue(revision);
        if (await command.ExecuteScalarAsync(ct) is null)
        {
            return;
        }
        await SupersedeStaleCasesAsync(connection, actor, revision, "lost_factor", now, ct);
        command.CommandText = """
            INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
            VALUES ($3,$1,'lost_factor','pending',$2,$4,$4)
            ON CONFLICT (actor,kind) WHERE state NOT IN ('withdrawn','rejected','closed') DO NOTHING
            """;
        command.Parameters.AddWithValue(Guid.NewGuid());
        command.Parameters.AddWithValue(now);
        await command.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
    }

    public async Task<bool> WithdrawAsync(AuthenticatedCookieState session, Guid id, long version, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(session);
        var now = clock.GetUtcNow();
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        if (!await LockActorAsync(connection, session, now, ct))
        {
            return false;
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            UPDATE identity_cases SET state='withdrawn',version=version+1,updated_at=$4
            WHERE id=$1 AND actor=$2 AND version=$3 AND state IN ('pending','review','blocked','approved')
            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(session.AccountId);
        cmd.Parameters.AddWithValue(version);
        cmd.Parameters.AddWithValue(now);
        var updated = await cmd.ExecuteNonQueryAsync(ct) == 1;
        await transaction.CommitAsync(ct);
        return updated;
    }

    internal static async Task SupersedeStaleCasesAsync(
        NpgsqlConnection connection, Guid actor, long revision, string kind, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH stale AS (
                UPDATE identity_cases SET state='withdrawn',version=version+1,updated_at=$4
                WHERE actor=$1 AND security_revision<>$2 AND kind=$3
                    AND state IN ('pending','review','blocked','approved','enrollment_required')
                    AND NOT EXISTS(SELECT 1 FROM identity_mfa_recovery_requirements r
                        WHERE r.case_id=identity_cases.id AND r.security_revision=$2)
                RETURNING id
            )
            DELETE FROM identity_mfa_recovery_requirements r USING stale s
            WHERE r.case_id=s.id AND r.security_revision<>$2
            """;
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(revision);
        cmd.Parameters.AddWithValue(kind);
        cmd.Parameters.AddWithValue(now);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<bool> LockActorAsync(
        NpgsqlConnection connection, AuthenticatedCookieState session, DateTimeOffset now, CancellationToken ct)
    {
        await using var account = connection.CreateCommand();
        account.CommandText = """
            SELECT 1 FROM "AspNetUsers" WHERE "Id"=$1 AND security_revision=$2 AND "Status"='active' FOR UPDATE
            """;
        account.Parameters.AddWithValue(session.AccountId);
        account.Parameters.AddWithValue(session.SecurityRevision);
        if (await account.ExecuteScalarAsync(ct) is null)
        {
            return false;
        }
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT 1 FROM identity_provider_sessions WHERE actor=$1 AND session_id=$2 AND security_revision=$3
                AND revoked_at_utc IS NULL AND idle_expires_at_utc>$4 AND absolute_expires_at_utc>$4 FOR UPDATE
            """;
        cmd.Parameters.AddWithValue(session.AccountId);
        cmd.Parameters.AddWithValue(session.SessionId);
        cmd.Parameters.AddWithValue(session.SecurityRevision);
        cmd.Parameters.AddWithValue(now);
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }

    internal static async Task RecordDependenciesAsync(
        NpgsqlConnection connection, Guid actor, Guid id, DateTimeOffset now, string? audit, CancellationToken ct)
    {
        await using var dependency = connection.CreateCommand();
        dependency.CommandText = """
            INSERT INTO identity_case_dependencies(case_id,product,status)
            SELECT $1,product,'Pending' FROM (
                SELECT product FROM identity_product_links WHERE actor=$2 AND (state='active' OR protected_history)
                UNION
                SELECT product FROM identity_session_client_bindings
                WHERE subject=$2 AND product<>'' AND revoked_at_utc IS NULL
            ) products
            """;
        dependency.Parameters.AddWithValue(id);
        dependency.Parameters.AddWithValue(actor);
        await dependency.ExecuteNonQueryAsync(ct);
        await using var publish = connection.CreateCommand();
        publish.CommandText = AccountLifecycleStore.RequestDeletionReviewSql;
        publish.Parameters.AddWithValue("actor", actor);
        publish.Parameters.AddWithValue("now", now);
        publish.Parameters.AddWithValue("payload_json", EventPayloadBuilder.DeletionReviewRequested(id.ToString("D")).Value.PayloadJson);
        publish.Parameters.AddWithValue("audit_outcome", audit ?? $"deletion_review:{id:D}");
        await publish.ExecuteScalarAsync(ct);
    }
}
