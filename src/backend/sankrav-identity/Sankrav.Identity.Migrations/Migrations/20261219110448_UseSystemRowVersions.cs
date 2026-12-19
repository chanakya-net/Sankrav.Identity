using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261219110448_UseSystemRowVersions : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<uint>(
            name: "xmin",
            table: "identity_feature_switches",
            type: "xid",
            rowVersion: true,
            nullable: false,
            defaultValue: 0u);

        migrationBuilder.AddColumn<uint>(
            name: "xmin",
            table: "identity_delivery_sink_messages",
            type: "xid",
            rowVersion: true,
            nullable: false,
            defaultValue: 0u);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "xmin",
            table: "identity_feature_switches");

        migrationBuilder.DropColumn(
            name: "xmin",
            table: "identity_delivery_sink_messages");
    }
}
