using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261218193547_PlatformTables : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "identity_delivery_sink_messages",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                channel = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                recipient = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                subject = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                body = table.Column<string>(type: "character varying(16000)", maxLength: 16000, nullable: false),
                correlation_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                attempt_count = table.Column<int>(type: "integer", nullable: false),
                created_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                next_attempt_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                delivered_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_identity_delivery_sink_messages", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "identity_feature_switch_audits",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                switch_name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                previous_value = table.Column<bool>(type: "boolean", nullable: false),
                new_value = table.Column<bool>(type: "boolean", nullable: false),
                actor = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                reason = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                occurred_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_identity_feature_switch_audits", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "identity_feature_switches",
            columns: table => new
            {
                name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                enabled = table.Column<bool>(type: "boolean", nullable: false),
                description = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                updated_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_identity_feature_switches", x => x.name);
            });

        migrationBuilder.CreateTable(
            name: "identity_key_references",
            columns: table => new
            {
                key_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                algorithm = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                state = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                created_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                state_changed_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_identity_key_references", x => x.key_id);
            });

        migrationBuilder.CreateIndex(
            name: "ix_identity_delivery_sink_channel_created",
            table: "identity_delivery_sink_messages",
            columns: new[] { "channel", "created_at_utc" });

        migrationBuilder.CreateIndex(
            name: "ix_identity_delivery_sink_status_next_attempt",
            table: "identity_delivery_sink_messages",
            columns: new[] { "status", "next_attempt_at_utc" });

        migrationBuilder.CreateIndex(
            name: "ix_identity_feature_switch_audits_switch_occurred",
            table: "identity_feature_switch_audits",
            columns: new[] { "switch_name", "occurred_at_utc" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "identity_delivery_sink_messages");

        migrationBuilder.DropTable(
            name: "identity_feature_switch_audits");

        migrationBuilder.DropTable(
            name: "identity_feature_switches");

        migrationBuilder.DropTable(
            name: "identity_key_references");
    }
}
