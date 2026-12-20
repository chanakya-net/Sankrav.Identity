using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220140000_PasskeyPilot")]
public sealed class PasskeyPilot : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            CREATE TABLE public.identity_passkey (
                credential_id bytea PRIMARY KEY, id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
                actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"), rp text NOT NULL,
                label varchar(48) NOT NULL, public_key bytea NOT NULL, created timestamptz NOT NULL,
                sign_count bigint NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
                backup_eligible boolean NOT NULL, backed_up boolean NOT NULL, revoked timestamptz
            );
            CREATE INDEX passkey_by_owner ON public.identity_passkey(actor,rp) WHERE revoked IS NULL;
            CREATE TABLE public.identity_passkey_challenge (
                digest bytea PRIMARY KEY, rp text NOT NULL, purpose text NOT NULL CHECK (purpose IN ('create','get')),
                actor uuid, session_digest bytea, state text NOT NULL, expires timestamptz NOT NULL
            );
            CREATE INDEX passkey_expiry ON public.identity_passkey_challenge(expires);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("DROP TABLE public.identity_passkey_challenge, public.identity_passkey");
    }
}
