using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Migrations.Migrations;

[DbContext(typeof(IdentityDbContext))]
[Migration("20261227010000_SignalBudgets")]
public sealed class SignalBudgets : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        ArgumentNullException.ThrowIfNull(migrationBuilder);
        migrationBuilder.Sql("""
            CREATE TABLE public.identity_signal_budget (
                product text PRIMARY KEY,
                slot integer NOT NULL UNIQUE CHECK (slot BETWEEN 1 AND 64),
                tokens numeric NOT NULL DEFAULT 120 CHECK (tokens BETWEEN 0 AND 120),
                refilled timestamptz NOT NULL DEFAULT '-infinity',
                links bigint NOT NULL DEFAULT 0,
                protections bigint NOT NULL DEFAULT 0,
                disconnects bigint NOT NULL DEFAULT 0,
                reviews bigint NOT NULL DEFAULT 0,
                denials bigint NOT NULL DEFAULT 0,
                link_limit bigint NOT NULL DEFAULT 100000,
                protection_limit bigint NOT NULL DEFAULT 100000,
                disconnect_limit bigint NOT NULL DEFAULT 100000,
                review_limit bigint NOT NULL DEFAULT 20000,
                denial_limit bigint NOT NULL DEFAULT 10000,
                CHECK (least(links, protections, disconnects, reviews, denials) >= 0),
                CHECK (least(link_limit, protection_limit, disconnect_limit, review_limit, denial_limit) >= 0),
                CHECK (link_limit + protection_limit + disconnect_limit + review_limit + denial_limit <= 500000)
            );
            WITH products AS (
                SELECT product FROM identity_client_registrations
                UNION SELECT product FROM identity_signal_receipts
                UNION SELECT product FROM identity_products
            ), accepted AS (
                SELECT product, count(*) FILTER (WHERE signal_type='LinkEstablished') AS links,
                    count(*) FILTER (WHERE signal_type='ProtectedBusinessHistoryEstablished') AS protections,
                    count(*) FILTER (WHERE signal_type='ApplicationDisconnect') AS disconnects,
                    count(*) FILTER (WHERE signal_type='ReviewStatus') AS reviews
                FROM identity_signal_receipts GROUP BY product
            ), refused AS (
                SELECT split_part(outcome,':',2) AS product, count(*) AS denials
                FROM account_audit WHERE method='signal' AND split_part(outcome,':',1) IN ('denied','conflict')
                GROUP BY 1
            )
            INSERT INTO identity_signal_budget(product,slot,links,protections,disconnects,reviews,denials)
            SELECT p.product,row_number() OVER (ORDER BY p.product),coalesce(links,0),coalesce(protections,0),
                coalesce(disconnects,0),coalesce(reviews,0),coalesce(denials,0)
            FROM products p LEFT JOIN accepted USING(product) LEFT JOIN refused USING(product);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Preserve signal accounting when rolling back the Host.");
}
