using ErrorOr;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Accounts;

internal sealed class AccountStore(
    AccountLimits limits,
    PasswordPolicy passwords,
    ProofIssuer issuer,
    CredentialWriter credentials,
    IOptions<AccountOptions> settings,
    NpgsqlDataSource database) : IAccountStore
{
    private const string PasswordOutcome = """
        WITH outcome AS (
          UPDATE "AspNetUsers" u SET
            "PasswordHash"=coalesce(@upgrade,"PasswordHash"),
            "AccessFailedCount"=CASE WHEN @valid OR "AccessFailedCount"+1>=@threshold THEN 0 ELSE "AccessFailedCount"+1 END,
            "LockoutEnd"=CASE WHEN NOT @valid AND "AccessFailedCount"+1>=@threshold THEN
              @now + @duration * (1 << least("LockoutLevel",6)) END,
            "LockoutLevel"="LockoutLevel"+CASE WHEN NOT @valid AND "AccessFailedCount"+1>=@threshold THEN 1 ELSE 0 END
          WHERE "Id"=@actor AND security_revision=@revision AND "Status"='active'
            AND ("LockoutEnd" IS NULL OR "LockoutEnd"<=@now)
            AND EXISTS(SELECT FROM account_contact c WHERE c.id=@contact AND c.actor=u."Id" AND c.state='verified'
              AND c.purpose='login' AND NOT EXISTS (
                SELECT FROM account_quarantine q WHERE c.kind=q.kind AND c.normalized=q.normalized))
          RETURNING "Id","LockoutEnd","TwoFactorEnabled"
        ), audit AS (
          INSERT INTO account_audit(actor,method,outcome,recorded)
          SELECT @actor,'password',CASE WHEN EXISTS(SELECT FROM outcome WHERE "LockoutEnd" IS NOT NULL) THEN 'lockout'
            WHEN @valid AND EXISTS(SELECT FROM outcome WHERE "TwoFactorEnabled") THEN 'mfa_required'
            WHEN @valid AND EXISTS(SELECT FROM outcome) THEN 'accepted' ELSE 'rejected' END,@now
        ) SELECT @valid AND EXISTS(SELECT FROM outcome), COALESCE((SELECT "TwoFactorEnabled" FROM outcome), false)
        """;

    public async Task<ErrorOr<Authentication>> SignInAsync(SignInCommand command, CancellationToken token)
    {
        var (address, password, origin, now) = command;
        var destination = address!;
        try
        {
            var result = await limits.ResolveAsync(destination, origin, now, false, token);
            if (!result.Allowed)
            {
                return Errors.Account.Unavailable;
            }

            var user = result.Blocked ? null : result.Candidate;
            var check = await passwords.CheckAsync(user?.Hash, password, token);
            if (check.Busy)
            {
                return Errors.Account.Unavailable;
            }

            await using var cmd = database.CreateCommand(PasswordOutcome);
            var p = cmd.Parameters;
            p.AddWithValue("now", now);
            p.AddWithValue("actor", NpgsqlDbType.Uuid, (object?)user?.Actor ?? DBNull.Value);
            p.AddWithValue("contact", user?.Contact ?? Guid.Empty);
            p.AddWithValue("revision", user?.Revision ?? 0);
            p.AddWithValue("valid", check.Valid);
            p.AddWithValue("upgrade", NpgsqlDbType.Text, (object?)check.Upgrade ?? DBNull.Value);
            p.AddWithValue("threshold", settings.Value.LockoutAttempts);
            p.AddWithValue("duration", TimeSpan.FromMinutes(settings.Value.LockoutMinutes));
            await using var reader = await cmd.ExecuteReaderAsync(token);
            if (await reader.ReadAsync(token) && reader.GetBoolean(0) && user is not null)
            {
                var needsMfa = reader.GetBoolean(1);
                AccountRuntime.Record("password", needsMfa ? "mfa_required" : "success");
                return new Authentication(user.Actor, user.Revision, "password", now, needsMfa);
            }

            AccountRuntime.Record("password", "rejected");
            return Errors.Account.Invalid;
        }
        catch (NpgsqlException)
        {
            AccountRuntime.Record("password", "unavailable");
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<Guid>> RequestAsync(RequestProofCommand command, CancellationToken token)
    {
        var (request, address, now) = command;
        var destination = address!;
        var id = Guid.NewGuid();
        try
        {
            Candidate? current = null;
            string? hash = null;
            if (request.Purpose != ProofPurpose.Change)
            {
                var lookup = await limits.ResolveAsync(destination, request.Origin, now, true, token);
                if (!lookup.Allowed)
                {
                    AccountRuntime.Record("issue", "limited");
                    return Errors.Account.Unavailable;
                }

                if (request.Purpose == ProofPurpose.Enrollment)
                {
                    hash = await passwords.HashAsync(request.Password!, token);
                    if (hash is null)
                    {
                        return Errors.Account.Unavailable;
                    }
                }

                current = lookup.Candidate;
                if (lookup.Blocked || !AccountRuntime.Eligible(request, current))
                {
                    return id;
                }
            }

            var plan = new IssuePlan(id, destination, current, hash, now);
            var issued = await issuer.IssueAsync(request, plan, token);
            AccountRuntime.Record(request.Purpose.ToString(), issued ? "requested" : "refused");
            if (!issued && request.Purpose == ProofPurpose.Change)
            {
                return Errors.Account.Restart;
            }

            return id;
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return id;
        }
        catch (NpgsqlException)
        {
            AccountRuntime.Record("issue", "unavailable");
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<Authentication>> VerifyAsync(VerifyProofCommand command, CancellationToken token)
    {
        var (proof, origin, now) = command;
        try
        {
            var outcome = await credentials.ConsumeAsync(proof, origin, now, token);
            AccountRuntime.Record(proof.Purpose.ToString(), outcome.Result is null ? "rejected" : "verified");
            if (outcome.Review)
            {
                return Errors.Account.Review;
            }

            if (outcome.Result is null)
            {
                return outcome.Limited ? Errors.Account.Unavailable : Errors.Account.Restart;
            }

            return outcome.Result;
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return Errors.Account.Restart;
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public async Task<ErrorOr<Success>> ResetAsync(ResetPasswordCommand command, CancellationToken token)
    {
        var (proof, password, origin, now) = command;
        try
        {
            var outcome = await credentials.ConsumeAsync(proof, origin, now, token);
            if (outcome.Result is null)
            {
                return outcome.Limited ? Errors.Account.Unavailable : Errors.Account.Restart;
            }

            return await ChangePasswordAsync(outcome.Result, password, now, token);
        }
        catch (NpgsqlException)
        {
            return Errors.Account.Unavailable;
        }
    }

    public Task<ErrorOr<Success>> SetPasswordAsync(SetPasswordCommand command, CancellationToken token) =>
        ChangePasswordAsync(command.Recent, command.Password, command.Now, token);

    private async Task<ErrorOr<Success>> ChangePasswordAsync(
        Authentication auth,
        string password,
        DateTimeOffset now,
        CancellationToken token)
    {
        var hash = await passwords.HashAsync(password, token);
        if (hash is null)
        {
            return Errors.Account.Unavailable;
        }

        return await credentials.WritePasswordAsync(auth, hash, now, token) ? Result.Success : Errors.Account.Restart;
    }

    public async Task<ErrorOr<Success>> ProtectAsync(ProtectAccountCommand command, CancellationToken token)
    {
        const string sql = """
            WITH changed AS (
              UPDATE "AspNetUsers" SET "ProtectedRecovery"=true,"UpdatedAtUtc"=@now WHERE "Id"=@actor RETURNING "Id"
            )
            INSERT INTO account_audit(actor,method,outcome,recorded) SELECT "Id",'recovery','protected',@now FROM changed
            """;
        await using var cmd = database.CreateCommand(sql);
        cmd.Parameters.AddWithValue("actor", command.Actor);
        cmd.Parameters.AddWithValue("now", command.Now);
        return await cmd.ExecuteNonQueryAsync(token) == 1 ? Result.Success : Errors.Account.Restart;
    }
}

internal static class AccountRuntime
{
    private static readonly System.Diagnostics.Metrics.Counter<long> Outcomes =
        IdentityTelemetry.Meter.CreateCounter<long>("identity.account.operations");
    internal static void Record(string method, string outcome) =>
        Outcomes.Add(1, new KeyValuePair<string, object?>("method", method), new KeyValuePair<string, object?>("outcome", outcome));

    internal static bool Eligible(ProofRequest request, Candidate? candidate)
    {
        if (request.Purpose == ProofPurpose.Reset)
        {
            return candidate is { State: "verified", Status: "active" };
        }

        if (candidate?.State == "verified")
        {
            return candidate.Status == "active";
        }

        return request.Registration is not null && (candidate is null || candidate is { Status: "pending", Protected: false });
    }
}
