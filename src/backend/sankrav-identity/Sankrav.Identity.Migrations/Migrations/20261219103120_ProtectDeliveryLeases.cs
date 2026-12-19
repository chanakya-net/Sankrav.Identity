using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261219103120_ProtectDeliveryLeases : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "ix_identity_delivery_sink_status_next_attempt",
            table: "identity_delivery_sink_messages");

        migrationBuilder.CreateIndex(
            name: "ix_identity_delivery_sink_due",
            table: "identity_delivery_sink_messages",
            column: "next_attempt_at_utc",
            filter: "status IN ('Pending', 'InProgress')");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "ix_identity_delivery_sink_due",
            table: "identity_delivery_sink_messages");

        migrationBuilder.CreateIndex(
            name: "ix_identity_delivery_sink_status_next_attempt",
            table: "identity_delivery_sink_messages",
            columns: new[] { "status", "next_attempt_at_utc" });
    }
}
