using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261219125952_OidcRegistryAndSessions : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "activated_at_utc",
            table: "identity_key_references",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "denied_at_utc",
            table: "identity_key_references",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "retired_at_utc",
            table: "identity_key_references",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.CreateTable(
            name: "identity_client_registrations",
            columns: table => new
            {
                application_id = table.Column<string>(type: "text", nullable: false),
                client_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                product = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                platform = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                environment = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                client_type = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                display_name = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                redirect_uris = table.Column<string[]>(type: "text[]", nullable: false),
                logout_uris = table.Column<string[]>(type: "text[]", nullable: false),
                backchannel_logout_uri = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                event_endpoint_uri = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                scopes = table.Column<string[]>(type: "text[]", nullable: false),
                key_references = table.Column<string[]>(type: "text[]", nullable: false),
                owner = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                disabled = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                updated_by = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                updated_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                xmin = table.Column<uint>(type: "xid", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_identity_client_registrations", x => x.application_id);
            });

        migrationBuilder.CreateTable(
            name: "identity_session_client_bindings",
            columns: table => new
            {
                session_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                client_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                subject = table.Column<Guid>(type: "uuid", nullable: false),
                auth_time_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                amr = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                security_revision = table.Column<long>(type: "bigint", nullable: false),
                created_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                last_issued_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                revoked_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_identity_session_client_bindings", x => new { x.session_id, x.client_id });
            });

        migrationBuilder.CreateIndex(
            name: "ux_identity_client_registrations_client_id",
            table: "identity_client_registrations",
            column: "client_id",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "ux_identity_client_registrations_product_platform_env",
            table: "identity_client_registrations",
            columns: new[] { "product", "platform", "environment" },
            unique: true);

        migrationBuilder.CreateIndex(
            name: "ix_identity_session_client_bindings_subject_session",
            table: "identity_session_client_bindings",
            columns: new[] { "subject", "session_id" });

        migrationBuilder.Sql(OidcSchema.Create);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(OidcSchema.Drop);

        migrationBuilder.DropTable(
            name: "identity_client_registrations");

        migrationBuilder.DropTable(
            name: "identity_session_client_bindings");

        migrationBuilder.DropColumn(
            name: "activated_at_utc",
            table: "identity_key_references");

        migrationBuilder.DropColumn(
            name: "denied_at_utc",
            table: "identity_key_references");

        migrationBuilder.DropColumn(
            name: "retired_at_utc",
            table: "identity_key_references");
    }
}
