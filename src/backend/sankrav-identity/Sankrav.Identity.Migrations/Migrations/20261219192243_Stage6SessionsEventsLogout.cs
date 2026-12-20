using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261219192243_Stage6SessionsEventsLogout : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "logout_delivery_needed",
            table: "identity_session_client_bindings",
            type: "boolean",
            nullable: false,
            defaultValue: true);

        migrationBuilder.AddColumn<string>(
            name: "product",
            table: "identity_session_client_bindings",
            type: "character varying(128)",
            maxLength: 128,
            nullable: false,
            defaultValue: "");

        migrationBuilder.AddColumn<long>(
            name: "contact_version",
            table: "AspNetUsers",
            type: "bigint",
            nullable: false,
            defaultValue: 0L);

        migrationBuilder.Sql(Stage6Schema.Create);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(Stage6Schema.Drop);

        migrationBuilder.DropColumn(
            name: "logout_delivery_needed",
            table: "identity_session_client_bindings");

        migrationBuilder.DropColumn(
            name: "product",
            table: "identity_session_client_bindings");

        migrationBuilder.DropColumn(
            name: "contact_version",
            table: "AspNetUsers");
    }
}
