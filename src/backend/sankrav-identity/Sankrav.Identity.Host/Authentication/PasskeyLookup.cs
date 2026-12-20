using IdentityDbContext = Sankrav.Identity.Infrastructure.Persistence.IdentityDbContext;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Host.Authentication;

// The regular Identity EF store remains responsible for users. The WebAuthn validator reads only active RP-scoped keys.
// Mutations are explicit SQL operations with current account, proof, row-version and audit checks.
internal sealed class PasskeyLookup(IdentityDbContext context, NpgsqlDataSource db, IOptions<IdentityPasskeyOptions> options)
    : UserStore<IdentityApplicationUser, IdentityRole<Guid>, IdentityDbContext, Guid>(context), IUserPasskeyStore<IdentityApplicationUser>
{
    async Task<IdentityApplicationUser?> IUserPasskeyStore<IdentityApplicationUser>.FindByPasskeyIdAsync(
        byte[] credentialId, CancellationToken cancellationToken)
    {
        await using var cmd = db.CreateCommand("""
            SELECT actor FROM identity_passkey WHERE credential_id=$1 AND rp=$2 AND revoked IS NULL
            """);
        cmd.Parameters.AddWithValue(credentialId);
        cmd.Parameters.AddWithValue(options.Value.ServerDomain!);
        return await cmd.ExecuteScalarAsync(cancellationToken) is Guid id
            ? await FindByIdAsync(id.ToString(), cancellationToken) : null;
    }

    async Task<IList<UserPasskeyInfo>> IUserPasskeyStore<IdentityApplicationUser>.GetPasskeysAsync(
        IdentityApplicationUser user, CancellationToken cancellationToken) =>
        await ReadAsync(user.Id, null, cancellationToken);

    async Task<UserPasskeyInfo?> IUserPasskeyStore<IdentityApplicationUser>.FindPasskeyAsync(
        IdentityApplicationUser user, byte[] credentialId, CancellationToken cancellationToken) =>
        (await ReadAsync(user.Id, credentialId, cancellationToken)).SingleOrDefault();

    private async Task<List<UserPasskeyInfo>> ReadAsync(Guid actor, byte[]? id, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            SELECT credential_id,public_key,created,sign_count,backup_eligible,backed_up,label
            FROM identity_passkey WHERE actor=$1 AND rp=$2 AND revoked IS NULL AND ($3::bytea IS NULL OR credential_id=$3)
            """);
        cmd.Parameters.AddWithValue(actor);
        cmd.Parameters.AddWithValue(options.Value.ServerDomain!);
        cmd.Parameters.AddWithValue((object?)id ?? DBNull.Value);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var keys = new List<UserPasskeyInfo>();
        while (await reader.ReadAsync(ct))
        {
            keys.Add(new UserPasskeyInfo(reader.GetFieldValue<byte[]>(0), reader.GetFieldValue<byte[]>(1),
                reader.GetDateTime(2), (uint)reader.GetInt64(3), [], true, reader.GetBoolean(4), reader.GetBoolean(5), [], [])
            {
                Name = reader.GetString(6)
            });
        }
        return keys;
    }
}
