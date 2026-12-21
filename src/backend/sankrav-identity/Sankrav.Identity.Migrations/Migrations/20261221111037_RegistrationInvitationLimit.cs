using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sankrav.Identity.Migrations.Migrations;

/// <inheritdoc />
public partial class _20261221111037_RegistrationInvitationLimit : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<int>(
            name: "invitation_days",
            table: "identity_client_registrations",
            type: "integer",
            nullable: false,
            defaultValue: 1);

        migrationBuilder.Sql("""
            -- Cancellations created before this migration must also survive a later increase.
            UPDATE public.identity_invitation_cancellation
            SET expires=greatest(expires, now()+interval '30 days 1 hour');
            UPDATE public.identity_client_registrations SET invitation_days=7
            WHERE product='garage' OR (product='retail' AND client_id='retail-web-' || environment);
            """);

        migrationBuilder.AddCheckConstraint(
            name: "ck_registration_invitation_days",
            table: "identity_client_registrations",
            sql: "invitation_days BETWEEN 1 AND 30");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropCheckConstraint(
            name: "ck_registration_invitation_days",
            table: "identity_client_registrations");

        migrationBuilder.DropColumn(
            name: "invitation_days",
            table: "identity_client_registrations");
    }
}
