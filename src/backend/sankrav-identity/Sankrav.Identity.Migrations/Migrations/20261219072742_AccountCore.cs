using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261219072742_AccountCore : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "Language",
            table: "AspNetUsers",
            type: "character varying(32)",
            maxLength: 32,
            nullable: false,
            defaultValue: "en");

        migrationBuilder.AddColumn<int>(
            name: "LockoutLevel",
            table: "AspNetUsers",
            type: "integer",
            nullable: false,
            defaultValue: 0);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "PasswordEnrolledAtUtc",
            table: "AspNetUsers",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "PasswordRevokedAtUtc",
            table: "AspNetUsers",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "PolicyAcceptedAtUtc",
            table: "AspNetUsers",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<long>(
            name: "ProfileVersion",
            table: "AspNetUsers",
            type: "bigint",
            nullable: false,
            defaultValue: 1L);

        migrationBuilder.AddColumn<bool>(
            name: "ProtectedRecovery",
            table: "AspNetUsers",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "Status",
            table: "AspNetUsers",
            type: "character varying(16)",
            maxLength: 16,
            nullable: false,
            defaultValue: "pending");

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "UpdatedAtUtc",
            table: "AspNetUsers",
            type: "timestamp with time zone",
            nullable: false,
            defaultValueSql: "CURRENT_TIMESTAMP");
        migrationBuilder.Sql(AccountSchema.Create);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(AccountSchema.Drop);
        migrationBuilder.DropColumn(
            name: "Language",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "LockoutLevel",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "PasswordEnrolledAtUtc",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "PasswordRevokedAtUtc",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "PolicyAcceptedAtUtc",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "ProfileVersion",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "ProtectedRecovery",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "Status",
            table: "AspNetUsers");

        migrationBuilder.DropColumn(
            name: "UpdatedAtUtc",
            table: "AspNetUsers");
    }
}
