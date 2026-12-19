using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261219172045_Stage5PortalAndMfa : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "shared_device_default",
            table: "identity_client_registrations",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "family_name",
            table: "AspNetUsers",
            type: "character varying(100)",
            maxLength: 100,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "given_name",
            table: "AspNetUsers",
            type: "character varying(100)",
            maxLength: 100,
            nullable: true);

        migrationBuilder.Sql(PortalSchema.Create);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(PortalSchema.Drop);

        migrationBuilder.DropColumn(
            name: "shared_device_default",
            table: "identity_client_registrations");

        migrationBuilder.DropColumn(
            name: "family_name",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "given_name",
            table: "AspNetUsers");
    }
}
