using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261220180000_ProductInvitations")]
public sealed class ProductInvitations : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            CREATE TABLE public.identity_invitation_mail (
                id uuid PRIMARY KEY,
                outcome text NOT NULL CHECK (outcome IN ('Queued','Submitted','Failed')),
                expires timestamptz NOT NULL
            );
            CREATE INDEX invitation_mail_expiry ON public.identity_invitation_mail(expires);
            CREATE TABLE public.identity_invitation (
                id uuid PRIMARY KEY,
                product text NOT NULL,
                client text NOT NULL,
                workspace text NOT NULL,
                offer uuid NOT NULL,
                version bigint NOT NULL CHECK (version > 0),
                address bytea NOT NULL,
                address_key bytea NOT NULL,
                expires timestamptz NOT NULL,
                mail_id uuid NOT NULL,
                link_digest bytea,
                code_digest bytea,
                attempts int NOT NULL DEFAULT 0,
                actor uuid,
                contact uuid,
                cancelled boolean NOT NULL DEFAULT false,
                handoff_digest bytea,
                handoff_until timestamptz,
                sid text,
                security_revision bigint,
                contact_version bigint,
                UNIQUE(product,client,workspace,offer,version),
                CHECK ((actor IS NULL) = (contact IS NULL)),
                CHECK (NOT cancelled OR (link_digest IS NULL AND code_digest IS NULL AND handoff_digest IS NULL))
            );
            CREATE INDEX invitation_expiry ON public.identity_invitation(expires);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            DELETE FROM public.account_delivery WHERE id IN (SELECT id FROM public.identity_invitation_mail);
            DROP TABLE public.identity_invitation, public.identity_invitation_mail;
            """);
    }
}
